// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/push/http/
// DigestingRequestBodyTest.kt and DigestingUploadStreamTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Crypto;
using LibSignal.Service.Messages;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks single-pass attachment transfer against local chat and CDN servers.</summary>
[TestClass]
public sealed partial class DigestingUploadStreamTests
{
    private const int ChunkSize = 8 * 1024 * 1024;
    private static readonly byte[] Key = new byte[64];

    /// <summary>Matches snapshot ciphertext and digest across CDN 2 and across the CDN 3 chunk boundary.</summary>
    [TestMethod]
    [DataRow(2, 131077, false)]
    [DataRow(3, ChunkSize + 13, false)]
    [DataRow(3, ChunkSize + 13, true)]
    public async Task SinglePassCreate(int cdnNumber, int size, bool incremental)
    {
        using var chatServer = new LocalSignalWebSocket();
        using var cdnServer = new LocalSignalWebSocket();
        using HttpClient cdn = ServiceApiTests.CreateHttpClient(cdnServer);
        await using var chat = ServiceTransportTests.OpenChat(chatServer, true);
        var push = new PushServiceSocket(cdn, cdn, new Dictionary<uint, HttpClient> { [(uint)cdnNumber] = cdn });
        var uploader = new AttachmentUploader(chat, new CdnUploads(push));
        byte[] content = GetInput(size);
        var progress = new UploadProgress();
        using var source = new ForwardOnlyInput(content);
        using var attachment = new SignalServiceAttachmentStream(source, content.Length, "application/octet-stream");

        long length = AttachmentCipherStreamUtil.GetCiphertextLength(PaddingInputStream.GetPaddedSize(content.Length));
        Task form = RunFormAsync(chatServer, cdnNumber, length);
        using var wire = new MemoryStream();
        Task transfer = RunCreateAsync();

        ResumableUploadSpec? saved = null;
        var result = await uploader.UploadSinglePassAsync(attachment, Key, incremental, progress, cdnServer.Token,
            (spec, _) => { saved = spec; return Task.CompletedTask; });
        await Task.WhenAll(form, transfer);
        Assert.IsNotNull(saved);
        Assert.AreEqual(content.LongLength, source.BytesRead);
        Assert.AreEqual(content.LongLength, result.PlaintextSize);
        Assert.AreEqual((uint)cdnNumber, result.Form.Cdn);
        byte[] expected = EncryptExpected(content, saved.AttachmentIv, incremental, result.Digest);
        Assert.IsTrue(expected.AsSpan().SequenceEqual(wire.ToArray()));
        long[] offsets = cdnNumber == 3 ? [ChunkSize, length] : [length];
        CollectionAssert.AreEqual(offsets, progress.Offsets);

        async Task RunCreateAsync()
        {
            await ServiceApiTests.RunHttpAsync(cdnServer, (head, bytes) =>
            {
                StringAssert.StartsWith(head, "POST /signed HTTP/1.1");
                StringAssert.Contains(head, "Authorization: signed");
                if (cdnNumber == 2)
                {
                    Assert.HasCount(0, bytes);
                    return (201, "Location: https://unused.invalid/resume\r\n", []);
                }
                Assert.HasCount(ChunkSize, bytes);
                StringAssert.Contains(head, $"Upload-Length: {length}\r\n");
                Assert.DoesNotContain("x-signal-checksum-sha256", head.ToLowerInvariant());
                wire.Write(bytes);
                return (201, $"Upload-Offset: {wire.Length}\r\n", []);
            });

            await ServiceApiTests.RunHttpAsync(cdnServer, (head, bytes) =>
            {
                if (cdnNumber == 2)
                {
                    StringAssert.StartsWith(head, "PUT /resume HTTP/1.1");
                    StringAssert.Contains(head, $"Content-Range: bytes 0-{length - 1}/{length}\r\n");
                    Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                }
                else
                {
                    StringAssert.StartsWith(head, "PATCH /signed/object HTTP/1.1");
                    StringAssert.Contains(head, $"Upload-Offset: {ChunkSize}\r\n");
                    StringAssert.Contains(head, "Authorization: signed");
                }
                wire.Write(bytes);
                Assert.AreEqual(length, wire.Length);
                return (204, cdnNumber == 3 ? $"Upload-Offset: {wire.Length}\r\n" : "", []);
            });
        }
    }

    /// <summary>Digests the complete input while omitting acknowledged bytes, including an entirely accepted upload.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(13, false)]
    [DataRow(32771, true)]
    [DataRow(-1, false)]
    [DataRow(-1, true)]
    public async Task SinglePassResume(int requestedOffset, bool incremental)
    {
        using var server = new LocalSignalWebSocket();
        using var transport = ServiceApiTests.CreateHttpClient(server);
        await using var chat = ServiceTransportTests.OpenChat(server, true);
        var push = new PushServiceSocket(transport, transport, new Dictionary<uint, HttpClient> { [3] = transport });
        var uploader = new AttachmentUploader(chat, new CdnUploads(push));
        var iv = ByteString.CopyFrom(new byte[16]);
        var spec = new ResumableUploadSpec(ByteString.CopyFrom(Key), iv, "object", 3, "https://unused.invalid/resume",
            (ulong)DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeMilliseconds(), new Dictionary<string, string> { ["Authorization"] = "resume" });
        byte[] content = GetInput(49152);
        using var ciphertext = new MemoryStream();
        using var mac = incremental ? new MemoryStream() : null;
        using var initial = new SignalServiceAttachmentStream(new MemoryStream(content), content.Length, "application/octet-stream");
        var expected = AttachmentPreparation.EncryptForUpload(initial, ciphertext, Key, mac, iv: iv.Span);
        long offset = requestedOffset == -1 ? ciphertext.Length : requestedOffset;
        var transfer = RunResumeAsync();

        using var source = new ForwardOnlyInput(content);
        using var attachment = new SignalServiceAttachmentStream(source, content.Length, "application/octet-stream");
        var progress = new UploadProgress();
        var result = await uploader.ResumeSinglePassAsync(spec, attachment, incremental, progress, server.Token);
        await transfer;
        Assert.AreEqual(content.Length, source.BytesRead);
        Assert.AreEqual(expected.PlaintextSize, result.PlaintextSize);
        AssertDigest(expected.Digest, result.Digest);
        long[] offsets = offset == ciphertext.Length ? [] : [ciphertext.Length];
        CollectionAssert.AreEqual(offsets, progress.Offsets);

        async Task RunResumeAsync()
        {
            await ServiceApiTests.RunHttpAsync(server, (head, bytes) =>
            {
                StringAssert.StartsWith(head, "HEAD /resume HTTP/1.1");
                StringAssert.Contains(head, "Authorization: resume");
                Assert.HasCount(0, bytes);
                return (200, $"Upload-Offset: {offset}\r\n", []);
            });

            if (offset == ciphertext.Length)
                return;
            await ServiceApiTests.RunHttpAsync(server, (head, bytes) =>
            {
                StringAssert.StartsWith(head, "PATCH /resume HTTP/1.1");
                StringAssert.Contains(head, $"Upload-Offset: {offset}\r\n");
                Assert.IsTrue(ciphertext.ToArray().AsSpan((int)offset).SequenceEqual(bytes));
                return (204, $"Upload-Offset: {ciphertext.Length}\r\n", []);
            });
        }
    }

    /// <summary>Stops input processing and releases the router after cancellation during the HTTP body.</summary>
    [TestMethod]
    public async Task CancelDuringTransfer()
    {
        using var chatServer = new LocalSignalWebSocket();
        using var cdnServer = new LocalSignalWebSocket();
        using HttpClient transport = ServiceApiTests.CreateHttpClient(cdnServer);
        using var canceled = new CancellationTokenSource();
        await using var chat = ServiceTransportTests.OpenChat(chatServer, true);
        var push = new PushServiceSocket(transport, transport, new Dictionary<uint, HttpClient> { [3] = transport });
        var uploader = new AttachmentUploader(chat, new CdnUploads(push));
        byte[] content = GetInput(ChunkSize + 13);
        using var source = new ForwardOnlyInput(content);
        using var attachment = new SignalServiceAttachmentStream(source, content.Length, "application/octet-stream")
        {
            CancellationToken = canceled.Token
        };
        long length = AttachmentCipherStreamUtil.GetCiphertextLength(PaddingInputStream.GetPaddedSize(content.Length));
        Task form = RunFormAsync(chatServer, 3, length);
        Task upload = cdnServer.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.StartsWith(request, "POST /signed HTTP/1.1");
            await ssl.ReadExactlyAsync(new byte[128], token);
            canceled.Cancel();
        });

        await Assert.ThrowsAsync<OperationCanceledException>(() => uploader.UploadSinglePassAsync(attachment, Key,
            cancellationToken: cdnServer.Token));
        await Task.WhenAll(form, upload);
        Assert.IsGreaterThan(0, source.BytesRead);
        Assert.IsLessThan(content.Length, source.BytesRead);
    }

    /// <summary>Preserves block order across buffer boundaries and rejects a backward read.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(359)]
    [DataRow(16384)]
    [DataRow(32017)]
    public async Task RouterPreservesOrder(int readSize)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var stream = new DigestingUploadStream(stop.Token);
        byte[] input = GetInput(64034);
        Task producer = Task.Run(() =>
        {
            stream.Write(input);
            stream.Complete();
        });
        Assert.AreEqual(0, await stream.ReadAsync(Memory<byte>.Empty, stop.Token));
        await stream.SkipToAsync(13, stop.Token);
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => stream.SkipToAsync(12, stop.Token));
        byte[] buffer = new byte[readSize];
        using var output = new MemoryStream();
        int read;
        while ((read = await stream.ReadAsync(buffer, stop.Token)) > 0)
            output.Write(buffer, 0, read);
        await producer;
        Assert.AreEqual(input.Length, stream.Position);
        Assert.IsTrue(input.AsSpan(13).SequenceEqual(output.ToArray()));
    }

    private static Task RunFormAsync(LocalSignalWebSocket server, int cdn, long length) =>
        server.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual($"/v4/attachments/form/upload?uploadLength={length}", request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 200,
                $$"""{"cdn":{{cdn}},"key":"object","headers":{"Authorization":"signed"},"signedUploadLocation":"https://unused.invalid/signed"}""", token);
        });

    private static byte[] GetInput(int length)
    {
        byte[] content = new byte[length];
        new Random(41).NextBytes(content);
        return content;
    }

    private static byte[] EncryptExpected(byte[] content, ByteString iv, bool incremental, AttachmentDigest digest)
    {
        using var ciphertext = new MemoryStream();
        using var macs = incremental ? new MemoryStream() : null;
        using var input = new SignalServiceAttachmentStream(new MemoryStream(content), content.Length, "application/octet-stream");
        var expected = AttachmentPreparation.EncryptForUpload(input, ciphertext, Key, macs, iv: iv.Span);
        AssertDigest(expected.Digest, digest);
        return ciphertext.ToArray();
    }

    private static void AssertDigest(AttachmentDigest expected, AttachmentDigest actual)
    {
        CollectionAssert.AreEqual(expected.Digest.ToArray(), actual.Digest.ToArray());
        CollectionAssert.AreEqual(expected.IncrementalDigest?.ToArray(), actual.IncrementalDigest?.ToArray());
        Assert.AreEqual(expected.IncrementalMacChunkSize, actual.IncrementalMacChunkSize);
    }

    private sealed class UploadProgress : IProgress<long>
    {
        internal List<long> Offsets { get; } = [];

        public void Report(long value) => Offsets.Add(value);
    }

    private sealed class ForwardOnlyInput(byte[] input) : MemoryStream(input, writable: false)
    {
        public override bool CanSeek => false;

        internal long BytesRead => base.Position;

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override long Seek(long offset, SeekOrigin loc) => throw new NotSupportedException();
    }
}
