// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/test/java/org/thoughtcrime/securesms/linkdevice/LinkDeviceRepositoryTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.MessageBackup;
using LibSignal.MessageBackup.Tests;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Link;
using LibSignal.Service.Messages;
using Microsoft.VisualStudio.TestTools.UnitTesting;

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

    /// <summary>Publishes an encrypted backup and authenticates the same frames on the receiving device.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task PublishesAndOpensArchive(bool large)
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
            await ServiceTransportTests.ReplyAsync(peer, publish, 204, null, token);
        });

        var uploaded = await transfers.PublishArchiveAsync(new DeviceId(2), 42, account, key, frames, fake.Token);
        Assert.AreEqual("archive", uploaded.Key);
        await exchange;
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
        private byte[]? uploaded;

        internal void ReplaceArchive(byte[] bytes) => uploaded = bytes;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                Assert.AreEqual("/transfer", request.RequestUri!.AbsolutePath);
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
