// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/test/java/org/thoughtcrime/securesms/linkdevice/LinkDeviceRepositoryTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.MessageBackup;
using LibSignal.MessageBackup.Tests;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.Service.Provisioning;
using Microsoft.Extensions.Time.Testing;
using Google.Protobuf;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Link;
using LibSignal.Service.Messages;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;
using ProvisioningAddress = LibSignal.Service.Proto.Provisioning.ProvisioningAddress;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the linked-device archive upload retry paths against local transports.</summary>
[TestClass]
public sealed class LinkedDeviceTransferTests
{
    /// <summary>Reads either an archive location or the primary device's decision without losing field presence.</summary>
    [TestMethod]
    [DataRow("""{"cdn":3,"key":"archive"}""", true, null)]
    [DataRow("""{"error":"RELINK_REQUESTED"}""", false, "RELINK_REQUESTED")]
    [DataRow("""{"error":"CONTINUE_WITHOUT_UPLOAD"}""", false, "CONTINUE_WITHOUT_UPLOAD")]
    [DataRow("""{"cdn":3}""", false, null)]
    [DataRow("""{"key":"archive"}""", false, null)]
    public async Task TransferArchiveDisposition(string body, bool hasArchive, string? error)
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        var link = new LinkDeviceApi(chat, null!);
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual("/v1/devices/transfer_archive?timeout=30", request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 200, body, token);
        });
        var response = await link.WaitForPrimaryDeviceAsync(cancellationToken: remote.Token);
        Assert.AreEqual(hasArchive, response.HasArchive);
        Assert.AreEqual(error, response.Error);
        var fields = JsonNode.Parse(body)!;
        Assert.AreEqual(fields["cdn"]?.GetValue<uint>(), response.Cdn);
        Assert.AreEqual(fields["key"]?.GetValue<string>(), response.Key);
        await server;
    }

    /// <summary>Continues polling after nonterminal statuses and waits only until the overall deadline.</summary>
    [TestMethod]
    [DataRow(404u, 2)]
    [DataRow(429u, 2)]
    [DataRow(400u, 0)]
    public async Task PollsAfterServiceStatus(uint status, int delaySeconds)
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        var clock = new PollClock();
        int budget = status == 429 ? 10 : 2;
        var transfer = new LinkedDeviceTransfer(new LinkDeviceApi(chat, null!), null!, null!, clock);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var first = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual($"/v1/devices/wait_for_linked_device/token?timeout={budget}", first.Path);
            await ServiceTransportTests.ReplyAsync(peer, first, status, null, token, "Retry-After: 2");
            if (status == 429)
            {
                var second = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("/v1/devices/wait_for_linked_device/token?timeout=8", second.Path);
                await ServiceTransportTests.ReplyAsync(peer, second, 200, """{"id":2,"registrationId":42}""", token);
            }
            await release.Task.WaitAsync(token);
        });
        var result = transfer.WaitForDeviceAsync("token", TimeSpan.FromSeconds(budget), remote.Token);
        if (delaySeconds > 0)
        {
            var delay = await clock.Delays.Reader.ReadAsync(remote.Token);
            Assert.AreEqual(TimeSpan.FromSeconds(delaySeconds), delay);
            Assert.IsFalse(result.IsCompleted);
            clock.Advance(delay);
        }

        try
        {
            if (status == 429)
                Assert.AreEqual(42, (await result)!.RegistrationId);
            else
                Assert.IsNull(await result);
        }
        finally
        {
            release.TrySetResult();
        }
        await server;
    }

    /// <summary>Waits until the overall deadline after the connection factory reports an I/O failure.</summary>
    [TestMethod]
    public async Task PollsThroughConnectionFailure()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using var chat = new SignalWebSocket(_ => throw new IOException("Offline."), true);
        var clock = new PollClock();
        var transfer = new LinkedDeviceTransfer(new LinkDeviceApi(chat, null!), null!, null!, clock);
        var result = transfer.WaitForArchiveAsync(TimeSpan.FromSeconds(2), deadline.Token);
        var delay = await clock.Delays.Reader.ReadAsync(deadline.Token);
        Assert.AreEqual(TimeSpan.FromSeconds(2), delay);
        clock.Advance(delay);
        Assert.IsNull(await result);
    }

    /// <summary>Handles an unanswered poll and tries again when there is time remaining.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task PollsThroughRequestTimeout(bool anotherPoll)
    {
        using var remote = new LocalSignalWebSocket();
        var chatTime = new FakeTimeProvider();
        var options = new SignalNetworkOptions
        {
            Tls = remote.Trust,
            UseDnsOverHttps = false,
            UseIpv6 = false,
            TimeProvider = chatTime
        };
        await using var chat = new SignalWebSocket(token => ChatConnection.ConnectAsync(remote.Uri,
            new ChatConnectionOptions { Credentials = new SignalCredentials("device", "secret") }, options, token), true);
        var clock = new PollClock();
        var transfer = new LinkedDeviceTransfer(new LinkDeviceApi(chat, null!), null!, null!, clock);
        var unanswered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int requestSeconds = anotherPoll ? 60 : 2;
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var first = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual($"/v1/devices/wait_for_linked_device/token?timeout={requestSeconds}", first.Path);
            unanswered.SetResult();
            if (anotherPoll)
            {
                var second = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("/v1/devices/wait_for_linked_device/token?timeout=3", second.Path);
                await ServiceTransportTests.ReplyAsync(peer, second, 200, """{"id":2,"registrationId":42}""", token);
            }
            await release.Task.WaitAsync(token);
        });
        var result = transfer.WaitForDeviceAsync("token", TimeSpan.FromSeconds(anotherPoll ? 68 : 2), remote.Token);
        try
        {
            await unanswered.Task.WaitAsync(remote.Token);
            clock.Advance(TimeSpan.FromSeconds(requestSeconds));
            chatTime.Advance(TimeSpan.FromSeconds(requestSeconds));
            if (anotherPoll)
            {
                var delay = await clock.Delays.Reader.ReadAsync(remote.Token);
                Assert.AreEqual(TimeSpan.FromSeconds(5), delay);
                clock.Advance(delay);
                Assert.AreEqual(42, (await result)!.RegistrationId);
            }
            else
                Assert.IsNull(await result);
        }
        finally
        {
            release.TrySetResult();
        }
        await server;
    }

    /// <summary>Expires provisioning at 90 seconds after the server allocates an address.</summary>
    [TestMethod]
    public async Task ProvisioningExpiresAtNinetySeconds()
    {
        using var remote = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions
        {
            Tls = remote.Trust,
            UseDnsOverHttps = false,
            UseIpv6 = false,
            TimeProvider = clock
        };
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            await ServiceTransportTests.PushAsync(peer, "/v1/address", 20,
                new ProvisioningAddress { Address = "provision-test" }.ToByteString(), token);
            var buffer = new byte[4096];
            ValueWebSocketReceiveResult result;
            do
            {
                result = await peer.ReceiveAsync(buffer.AsMemory(), token);
            } while (result.MessageType != WebSocketMessageType.Close);
            Assert.AreEqual(WebSocketCloseStatus.NormalClosure, peer.CloseStatus);
        });
        await using var socket = await ProvisioningSocket.ConnectAsync(new UriBuilder(remote.Uri) { Scheme = "https" }.Uri,
            options, remote.Token);
        var qr = await socket.GetLinkUriAsync(false, remote.Token);
        StringAssert.Contains(qr.Query, "uuid=provision-test");
        var pending = socket.ReceiveLinkMessageAsync(remote.Token);
        clock.Advance(TimeSpan.FromSeconds(89));
        Assert.IsFalse(pending.IsCompleted);
        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending);
        await server.WaitAsync(remote.Token);
    }

    private sealed class PollClock : TimeProvider
    {
        private readonly FakeTimeProvider clock = new();
        internal Channel<TimeSpan> Delays { get; } = Channel.CreateUnbounded<TimeSpan>();
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();
        public override long GetTimestamp() => clock.GetTimestamp();
        public override long TimestampFrequency => clock.TimestampFrequency;
        internal void Advance(TimeSpan by) => clock.Advance(by);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = clock.CreateTimer(callback, state, dueTime, period);
            Delays.Writer.TryWrite(dueTime);
            return timer;
        }
    }

    /// <summary>Publishes an encrypted backup and authenticates the same frames on the receiving device.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    public async Task PublishesAndOpensArchive(bool large, bool dropFirstPublish)
    {
        using var fake = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(fake, true);
        using var cdn = new ArchiveCdn();
        using var http = new HttpClient(cdn) { BaseAddress = new Uri("https://cdn.invalid") };
        var socket = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient> { [3] = http });
        var uploader = new AttachmentUploader(chat, new CdnUploads(socket));
        var transfers = new LinkedDeviceTransfer(new LinkDeviceApi(chat, null!), uploader, socket);
        var account = new Aci(Guid.Parse(BackupFixtures.AciString));
        var key = LinkedDeviceTransfer.GenerateArchiveKey();
        using var frames = BackupFixtures.ReadJsonProto(Path.Combine(BackupFixtures.TestCases, "valid", "account-data.jsonproto"));
        byte[]? firstPublish = null;
        Task exchange = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var form = await ServiceTransportTests.ReadRequestAsync(peer, token);
            StringAssert.StartsWith(form.Path, "/v4/attachments/form/upload?uploadLength=");
            await ServiceTransportTests.ReplyAsync(peer, form, 200,
                """{"cdn":3,"key":"archive","headers":{},"signedUploadLocation":"https://unused.invalid/transfer"}""", token);
            var publish = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("PUT", publish.Verb);
            Assert.AreEqual("/v1/devices/transfer_archive", publish.Path);
            var json = JsonNode.Parse(publish.Body.Span)!;
            Assert.AreEqual(2, json["destinationDeviceId"]!.GetValue<int>());
            Assert.AreEqual(42, json["destinationDeviceRegistrationId"]!.GetValue<int>());
            Assert.AreEqual("archive", json["transferArchive"]!["key"]!.GetValue<string>());
            if (dropFirstPublish)
                firstPublish = publish.Body.ToByteArray();
            else
                await ServiceTransportTests.ReplyAsync(peer, publish, 204, null, token);
        });
        Task? retry = dropFirstPublish ? RetryPublishAsync() : null;
        async Task RetryPublishAsync()
        {
            await exchange.WaitAsync(fake.Token);
            await fake.RunAsync(async (ssl, upgrade, token) =>
            {
                using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
                var publish = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("PUT", publish.Verb);
                Assert.AreEqual("/v1/devices/transfer_archive", publish.Path);
                CollectionAssert.AreEqual(firstPublish, publish.Body.ToByteArray());
                await ServiceTransportTests.ReplyAsync(peer, publish, 204, null, token);
            });
        }

        var uploaded = await transfers.PublishArchiveAsync(new DeviceId(2), 42, account, key, frames, fake.Token);
        Assert.AreEqual("archive", uploaded.Key);
        await exchange;
        if (retry is not null)
            await retry;
        Assert.AreEqual(1, cdn.Uploads);
        if (large)
        {
            var backupKey = MessageBackupKey.Derive(key, key.DeriveBackupId(account));
            cdn.ReplaceArchive(BackupFrameTests.MakeContainer(frames.ToArray(), backupKey, pad: true,
                paddingLength: 16 * 1024 * 1024));
        }
        long start = GC.GetTotalAllocatedBytes(precise: true);
        using var opened = await transfers.OpenArchiveAsync(new TransferArchiveResponse(3, uploaded.Key, null), account, key,
            cancellationToken: fake.Token);
        if (large)
            Assert.IsLessThan(8 * 1024 * 1024L, GC.GetTotalAllocatedBytes(precise: true) - start);
        using var result = new MemoryStream();
        await opened.CopyToAsync(result, fake.Token);
        CollectionAssert.AreEqual(frames.ToArray(), result.ToArray());
    }

    /// <summary>Resumes on network failure, replaces an expired upload, and surfaces definite CDN rejections.</summary>
    [TestMethod]
    [DataRow("renew")]
    [DataRow("resume")]
    [DataRow("reject")]
    public async Task UploadRetries(string behavior)
    {
        using var fake = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(fake, true);
        byte[] ciphertext = Enumerable.Range(1, 16).Select(value => (byte)value).ToArray();
        using var cdn = new LocalCdn(behavior, ciphertext);
        using var http = new HttpClient(cdn) { BaseAddress = new Uri("https://cdn.invalid") };
        var socket = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient> { [3] = http });
        var uploader = new AttachmentUploader(chat, new CdnUploads(socket));
        using var payload = new MemoryStream(ciphertext);
        Task exchange = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            int forms = behavior == "renew" ? 2 : 1;
            for (int i = 1; i <= forms; i++)
            {
                var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("GET", request.Verb);
                Assert.AreEqual($"/v4/attachments/form/upload?uploadLength={ciphertext.Length}", request.Path);
                await ServiceTransportTests.ReplyAsync(peer, request, 200,
                    $$"""{"cdn":3,"key":"archive-{{i}}","headers":{},"signedUploadLocation":"https://unused.invalid/transfer"}""", token);
            }
        });

        if (behavior == "reject")
        {
            var error = await Assert.ThrowsExactlyAsync<CdnUploadException>(() => uploader.UploadPreparedArchiveAsync(payload, fake.Token));
            Assert.AreEqual(CdnUploadFailure.InvalidRequest, error.Failure);
            CollectionAssert.AreEqual(new[] { "POST /transfer" }, cdn.Requests);
        }
        else
        {
            var form = await uploader.UploadPreparedArchiveAsync(payload, fake.Token);
            Assert.AreEqual(behavior == "renew" ? "archive-2" : "archive-1", form.Key);
            string[] expected = ["POST /transfer", "HEAD /transfer/archive-1",
                behavior == "renew" ? "POST /transfer" : "PATCH /transfer/archive-1"];
            CollectionAssert.AreEqual(expected, cdn.Requests);
        }
        await exchange;
    }

    private sealed class LocalCdn(string behavior, byte[] ciphertext) : HttpMessageHandler
    {
        internal List<string> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add($"{request.Method} {request.RequestUri!.AbsolutePath}");
            byte[] body = request.Content is { } content ? await content.ReadAsByteArrayAsync(cancellationToken) : [];
            var response = new HttpResponseMessage(HttpStatusCode.NoContent);
            if (request.Method == HttpMethod.Post)
            {
                CollectionAssert.AreEqual(ciphertext, body);
                Assert.AreEqual(Convert.ToBase64String(SHA256.HashData(ciphertext)),
                    request.Headers.GetValues("x-signal-checksum-sha256").Single());
                if (behavior == "reject")
                    response.StatusCode = HttpStatusCode.BadRequest;
                else if (Requests.Count == 1)
                    response.StatusCode = HttpStatusCode.ServiceUnavailable;
                else
                    response.Headers.Add("Upload-Offset", ciphertext.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            else if (request.Method == HttpMethod.Head)
            {
                Assert.IsEmpty(body);
                response.StatusCode = behavior == "renew" ? HttpStatusCode.Gone : HttpStatusCode.OK;
                if (behavior == "resume")
                    response.Headers.Add("Upload-Offset", "4");
            }
            else
            {
                Assert.AreEqual(HttpMethod.Patch, request.Method);
                Assert.AreEqual("4", request.Headers.GetValues("Upload-Offset").Single());
                CollectionAssert.AreEqual(ciphertext[4..], body);
                response.Headers.Add("Upload-Offset", ciphertext.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            return response;
        }
    }

    private sealed class ArchiveCdn : HttpMessageHandler
    {
        internal int Uploads { get; private set; }
        private byte[]? uploaded;

        internal void ReplaceArchive(byte[] bytes) => uploaded = bytes;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                Assert.AreEqual("/transfer", request.RequestUri!.AbsolutePath);
                Uploads++;
                uploaded = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
                var accepted = new HttpResponseMessage(HttpStatusCode.Created);
                accepted.Headers.Add("Upload-Offset", uploaded.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
                return accepted;
            }
            Assert.AreEqual(HttpMethod.Get, request.Method);
            Assert.AreEqual("/attachments/archive", request.RequestUri!.AbsolutePath);
            return new(HttpStatusCode.OK) { Content = new ByteArrayContent(uploaded!) };
        }
    }
}
