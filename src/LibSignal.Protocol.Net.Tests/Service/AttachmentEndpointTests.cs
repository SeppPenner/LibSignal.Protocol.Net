// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/AttachmentUploader.kt
// and lib/network/src/main/java/org/signal/network/api/CdnApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Crypto;
using LibSignal.Service.Messages;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks failures at each attachment upload entry point.</summary>
[TestClass]
public sealed class AttachmentEndpointTests
{
    /// <summary>Enumerates upload API methods and distinguishes the two resume overloads.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(AttachmentUploader)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .Select(method => new object[] { method.Name, method.GetParameters()[0].ParameterType == typeof(ChatUploadForm) });

    /// <summary>Checks that failed upload form and offset requests terminate the upload with the mapped error.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint, bool raw)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        await using var chat = ServiceTransportTests.OpenChat(fake, true);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [3] = client });
        var uploader = new AttachmentUploader(chat, new CdnUploads(socket));
        var token = fake.Token;
        byte[] key = new byte[64];
        using var attachment = new SignalServiceAttachmentStream(new MemoryStream("upload"u8.ToArray()), 6, "application/octet-stream");

        if (endpoint.StartsWith("Resume", StringComparison.Ordinal))
        {
            var location = new Uri("https://unused.invalid/resume");
            var headers = new Dictionary<string, string> { ["Authorization"] = "Basic upload" };
            var form = new ChatUploadForm(3, "object", headers, location);
            var spec = new ResumableUploadSpec(ByteString.CopyFrom(key), ByteString.CopyFrom(new byte[16]), form.Key, form.Cdn,
                location.AbsoluteUri, (ulong)DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeMilliseconds(), headers);
            using var ciphertext = new MemoryStream(new byte[604]);
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, "HEAD /resume HTTP/1.1");
                StringAssert.Contains(head, "Authorization: Basic upload");
                StringAssert.Contains(head, "Tus-Resumable: 1.0.0");
                Assert.HasCount(0, bytes);
                return (410, "", []);
            });
            var error = await Assert.ThrowsExactlyAsync<CdnUploadException>(() => (endpoint, raw) switch
            {
                (nameof(AttachmentUploader.ResumeAsync), true) => uploader.ResumeAsync(form, location, ciphertext, cancellationToken: token),
                (nameof(AttachmentUploader.ResumeAsync), false) => uploader.ResumeAsync(spec, attachment, cancellationToken: token),
                (nameof(AttachmentUploader.ResumeSinglePassAsync), false) => uploader.ResumeSinglePassAsync(spec, attachment,
                    cancellationToken: token),
                _ => throw new AssertFailedException($"Missing attachment resume fixture for {endpoint}.")
            });
            Assert.AreEqual(CdnUploadFailure.InvalidResumeLocation, error.Failure);
            Assert.AreEqual(410, error.StatusCode);
            await server;
            return;
        }

        ulong length = (ulong)AttachmentCipherStreamUtil.GetCiphertextLength(PaddingInputStream.GetPaddedSize(attachment.Length));
        Task exchange = fake.RunAsync(async (ssl, upgrade, serverToken) =>
        {
            StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual($"/v4/attachments/form/upload?uploadLength={length}", request.Path);
            Assert.IsFalse(request.HasBody);
            await ServiceTransportTests.ReplyAsync(peer, request, 413, null, serverToken);
        });
        var rejected = await Assert.ThrowsExactlyAsync<ChatResponseException>(() => endpoint switch
        {
            nameof(AttachmentUploader.GetUploadFormAsync) => uploader.GetUploadFormAsync(length, token),
            nameof(AttachmentUploader.CreateResumableUploadSpecAsync) => uploader.CreateResumableUploadSpecAsync(length, token),
            nameof(AttachmentUploader.UploadAsync) => uploader.UploadAsync(attachment, key, cancellationToken: token),
            nameof(AttachmentUploader.UploadSinglePassAsync) => uploader.UploadSinglePassAsync(attachment, key, cancellationToken: token),
            _ => throw new AssertFailedException($"Missing upload form fixture for {endpoint}.")
        });
        Assert.AreEqual(413, rejected.Response.StatusCode);
        Assert.AreEqual(ChatFailureKind.ServiceSpecific, rejected.Kind);
        await exchange;
    }
}
