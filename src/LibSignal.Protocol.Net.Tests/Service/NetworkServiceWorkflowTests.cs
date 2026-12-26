// SPDX-License-Identifier: AGPL-3.0-only
// Exercises Signal-Android v8.40.2 network archive, profile, PIN and transcript workflows.

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Archive;
using LibSignal.Service.Messages;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Profiles;
using LibSignal.Service.Proto;
using LibSignal.Service.Svr;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the app-facing workflows layered over the shipped network endpoints.</summary>
[TestClass]
public sealed class NetworkServiceWorkflowTests
{
    private static readonly Aci Account = new(Guid.Parse("60b6f576-c960-4ae3-9051-45f1f83e0d1b"));

    /// <summary>Rejects empty, ascending, descending and repeated decimal digits across scripts.</summary>
    [TestMethod]
    [DataRow("", false)]
    [DataRow("  ", false)]
    [DataRow("1", false)]
    [DataRow("1234", false)]
    [DataRow("4321", false)]
    [DataRow("7777", false)]
    [DataRow("١٢٣٤", false)]
    [DataRow("４٣2１", false)]
    [DataRow("9", false)]
    [DataRow("7890", true)]
    [DataRow("123a", true)]
    [DataRow(" 8642 ", true)]
    public void PinPolicyMatchesAndroid(string pin, bool accepted) =>
        Assert.AreEqual(accepted, PinValidityChecker.IsValid(pin));

    /// <summary>Uses the V2 send status, strips view-once pointers, and includes the own ACI in story transcripts.</summary>
    [TestMethod]
    public void V2TranscriptProjection()
    {
        const ulong timestamp = 1_750_000_000_000;
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeMilliseconds((long)timestamp + 100));
        var target = new Aci(Guid.Parse("92b6f576-c960-4ae3-9051-45f1f83e0d1b")).ToServiceId();
        var message = new DataMessage { Timestamp = timestamp, IsViewOnce = true, ExpireTimer = 15 };
        message.Attachments.Add(new AttachmentPointer { CdnKey = "view-once" });
        var content = new Content { DataMessage = message };
        var sent = SentTranscripts.ForMessage(content, timestamp, [new SendMessageResult.Success(target, [new DeviceId(1)],
            true, false, TimeSpan.Zero, content)], target, false, timeProvider: clock);
        Assert.AreEqual(timestamp + 100, sent.ExpirationStartTimestamp);
        Assert.IsTrue(sent.UnidentifiedStatus.Single().Unidentified);
        Assert.AreEqual(ByteString.CopyFrom(target.ToBinary()), sent.DestinationServiceIdBinary);
        Assert.IsEmpty(sent.Message.Attachments);
        Assert.AreEqual("view-once", message.Attachments.Single().CdnKey);

        var manifest = new SyncMessage.Types.Sent.Types.StoryMessageRecipient
        {
            DestinationServiceIdBinary = ByteString.CopyFrom(target.ToBinary()),
            IsAllowedToReply = true
        };
        var story = SentTranscripts.ForStory(null, timestamp, Account, [manifest, manifest.Clone()], recipientUpdate: true);
        Assert.AreEqual(ByteString.CopyFrom(Account.ToBinary()), story.DestinationServiceIdBinary);
        Assert.AreEqual(manifest, story.StoryMessageRecipients.Single());
        Assert.IsFalse(story.UnidentifiedStatus.Single().Unidentified);
        Assert.IsTrue(story.IsRecipientUpdate);
    }

    /// <summary>Uses a single credentials fetch for a linked device and prefetches only beyond the three-day horizon.</summary>
    [TestMethod]
    public async Task ArchiveServiceUsesPersistedCredentialHorizon()
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        var now = DateTimeOffset.FromUnixTimeSeconds(1_750_032_000);
        var clock = new FakeTimeProvider(now);
        var storage = new ArchiveCache();
        var service = new ArchiveService(new ArchiveApi(chat, null!, null!), storage, null!, clock);
        long day = new DateTimeOffset(now.UtcDateTime.Date).ToUnixTimeSeconds();
        string JsonCredentials(long start) => FormattableString.Invariant(
            $$$"""{"credentials":{"messages":[{"credential":"AQID","redemptionTime":{{{start}}}},{"credential":"AQID","redemptionTime":{{{start + 3 * 86400}}}}],"media":[{"credential":"BAUG","redemptionTime":{{{start}}}},{"credential":"BAUG","redemptionTime":{{{start + 3 * 86400}}}}]}}""");
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            foreach (long start in new[] { day, day + 86400 })
            {
                var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("GET", request.Verb);
                Assert.AreEqual($"/v1/archives/auth?redemptionStartSeconds={start}&redemptionEndSeconds={start + 604800}", request.Path);
                await ServiceTransportTests.ReplyAsync(peer, request, 200, JsonCredentials(start), token);
            }
        });

        var access = await service.GetArchiveServiceAccessAsync(remote.Token);
        Assert.AreEqual((ulong)day, access.Messages.Credential.RedemptionTime);
        CollectionAssert.AreEqual(new byte[] { 4, 5, 6 }, access.Media.Credential.Credential.ToArray());
        var second = await service.GetArchiveServiceAccessAsync(remote.Token);
        Assert.AreEqual(access, second);
        await service.RefreshServiceCredentialsIfNecessaryAsync(remote.Token);
        Assert.AreEqual(1, storage.Saves);
        clock.Advance(TimeSpan.FromDays(1));
        await service.RefreshServiceCredentialsIfNecessaryAsync(remote.Token);
        Assert.AreEqual(2, storage.Saves);
        Assert.IsFalse(storage.State.Messages.Initialized);
        Assert.IsFalse(storage.State.Media.Initialized);
        Assert.AreEqual((ulong)(day + 86400), storage.State.Messages.Credentials.Min(entry => entry.RedemptionTime));
        await server;
    }

    /// <summary>Allocates a signed upload session and records the pinned seven-day lifetime.</summary>
    [TestMethod]
    [DataRow(2u)]
    [DataRow(3u)]
    public async Task CreatesPersistableResumableUploadSpec(uint cdn)
    {
        using var remote = new LocalSignalWebSocket();
        using var cdnServer = new LocalSignalWebSocket();
        using var client = ServiceApiTests.CreateHttpClient(cdnServer);
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        var now = DateTimeOffset.FromUnixTimeMilliseconds(1_750_000_000_000);
        var clock = new FakeTimeProvider(now);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [cdn] = client });
        var uploader = new AttachmentUploader(chat, new CdnUploads(socket), clock);
        const string signed = "https://signed.invalid/upload";
        Task chatExchange = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var form = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("/v4/attachments/form/upload?uploadLength=888", form.Path);
            await ServiceTransportTests.ReplyAsync(peer, form, 200,
                $$$"""{"cdn":{{{cdn}}},"key":"object","headers":{"Authorization":"Bearer fixture"},"signedUploadLocation":"{{{signed}}}"}""",
                token);
        });
        Task cdnExchange = ServiceApiTests.RunHttpAsync(cdnServer, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "POST /upload HTTP/1.1");
            StringAssert.Contains(head, "Authorization: Bearer fixture");
            if (cdn == 3)
                StringAssert.Contains(head, "Upload-Defer-Length: 1");
            Assert.IsEmpty(bytes);
            return (201, "Location: /resumable\r\n", []);
        });

        var spec = await uploader.CreateResumableUploadSpecAsync(888, remote.Token);
        Assert.AreEqual(cdn, spec.CdnNumber);
        Assert.AreEqual("object", spec.CdnKey);
        Assert.AreEqual("https://signed.invalid/resumable", spec.ResumeLocation);
        Assert.AreEqual("Bearer fixture", spec.Headers["Authorization"]);
        Assert.AreEqual(64, spec.AttachmentKey.Length);
        Assert.AreEqual(16, spec.AttachmentIv.Length);
        Assert.AreEqual(1_750_604_800_000UL, spec.ExpirationTimestamp);
        Assert.AreEqual(spec.AttachmentKey, ResumableUploadSpec.Deserialize(spec.Serialize()).AttachmentKey);
        await Task.WhenAll(chatExchange, cdnExchange);
    }

    /// <summary>Preserves completed and HTTP 404 outcomes when fetching profiles in a batch.</summary>
    [TestMethod]
    public async Task ProfileRepositoryClassifiesBatchResults()
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        var profiles = new ProfileRepository(new ProfileService(chat, chat, null!));
        var unregistered = new Aci(Guid.Parse("70b6f576-c960-4ae3-9051-45f1f83e0d1b")).ToServiceId();
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (int i = 0; i < 2; i++)
            {
                var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("GET", request.Verb);
                bool present = request.Path == $"/v1/profile/{Account}";
                if (!present)
                    Assert.AreEqual($"/v1/profile/{unregistered}", request.Path);
                await ServiceTransportTests.ReplyAsync(peer, request, present ? 200u : 404u,
                    present ? """{"avatar":"profile/avatar"}""" : null, token);
            }
        });
        ProfileFetchRequest<int>[] requests = [new(1, Account.ToServiceId()), new(2, unregistered)];
        var result = await profiles.FetchProfilesAsync(requests, remote.Token);
        Assert.AreEqual("profile/avatar", result.Successes[1].Profile.Avatar);
        Assert.AreEqual(2, result.Unregistered.Single());
        Assert.IsEmpty(result.RetryableFailures);
        Assert.IsNull(result.Error);
        await server;
    }

    /// <summary>Keeps a rate-limited profile lookup pending and preserves the service's retry delay.</summary>
    [TestMethod]
    public async Task ProfileRepositoryReportsRateLimitedWork()
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        var profiles = new ProfileRepository(new ProfileService(chat, chat, null!));
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual($"/v1/profile/{Account}", request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 429, null, token, "Retry-After: 17");
        });
        ProfileFetchRequest<int>[] requests = [new(7, Account.ToServiceId())];
        var result = await profiles.FetchProfilesAsync(requests, remote.Token);
        Assert.IsEmpty(result.Successes);
        Assert.IsEmpty(result.Unregistered);
        Assert.AreEqual(7, result.RetryableFailures.Single());
        Assert.AreEqual(17L, result.RetryAfterSeconds);
        Assert.AreEqual(429, Assert.IsInstanceOfType<ServiceStatusException>(result.Error).StatusCode);
        await server;
    }

    internal sealed class ArchiveCache : IArchiveCacheStore
    {
        internal ArchiveCacheState State { get; private set; } = ArchiveCacheState.Empty;
        internal int Saves { get; private set; }
        public Aci Account => NetworkServiceWorkflowTests.Account;
        public BackupKey MessageKey { get; } = new(new byte[32]);
        public BackupKey MediaKey { get; } = new(Enumerable.Repeat((byte)0xab, 32).ToArray());
        public bool IsLinkedDevice { get; init; } = true;
        public bool IsBeforeRestore => false;

        public Task<ArchiveCacheState> ReadAsync(CancellationToken cancellationToken) => Task.FromResult(State);

        public Task SaveAsync(ArchiveCacheState state, CancellationToken cancellationToken)
        {
            State = state;
            Saves++;
            return Task.CompletedTask;
        }

        public Task OnNotEntitledAsync(CancellationToken cancellationToken) =>
            throw new AssertFailedException("Unexpected entitlement rejection.");
    }
}
