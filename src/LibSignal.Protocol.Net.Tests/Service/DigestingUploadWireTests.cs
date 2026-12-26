// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/push/http/
// DigestingRequestBodyTest.kt and DigestingUploadStreamTest.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Protocol;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Crypto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class DigestingUploadStreamTests
{
    private const int ReferenceLength = 1_000_000;
    private const string MediaType = "application/octet-stream";

    /// <summary>Compares full and resumed bodies over the original byte offsets and chunk lengths.</summary>
    [TestMethod]
    [DataRow(70_000, 0, int.MaxValue, false)]
    [DataRow(70_000, 35_000, int.MaxValue, false)]
    [DataRow(ReferenceLength, 0, 100_000, false)]
    [DataRow(ReferenceLength, 0, 64_000, true)]
    [DataRow(ReferenceLength, 123_457, 100_000, false)]
    [DataRow(ReferenceLength, 0, 1000, false)]
    [DataRow(ReferenceLength, 0, 4099, false)]
    [DataRow(ReferenceLength, -1, 100_000, false)]
    [DataRow(ReferenceLength, 0, 300_000, false)]
    [DataRow(ReferenceLength, 200_003, 64_000, true)]
    [DataRow(ReferenceLength, 0, -1, false)]
    [DataRow(ReferenceLength, 0, 0, false)]
    public async Task OriginalCiphertextChunks(int plaintextLength, int start, int chunkSize, bool incremental)
    {
        byte[] input = GetInput(plaintextLength);
        byte[] key = GetInput(64);
        byte[] iv = GetInput(16);
        long length = AttachmentCipherStreamUtil.GetCiphertextLength(plaintextLength);
        int macChunk = incremental ? IncrementalMac.CalculateChunkSize((ulong)length) : 0;
        using var snapshot = new MemoryStream();
        using var expectedMac = incremental ? new MemoryStream() : null;
        var single = new AttachmentCipherOutputStream(snapshot, key, iv, true, expectedMac, macChunk);
        using (single)
            single.Write(input);
        byte[] expected = snapshot.ToArray();
        Assert.AreEqual(length, expected.LongLength);

        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var router = new DigestingUploadStream(stop.Token);
        using var chunkMac = incremental ? new MemoryStream() : null;
        Task<AttachmentDigest> producer = Task.Run(() =>
        {
            try
            {
                var cipher = new AttachmentCipherOutputStream(router, key, iv, true, chunkMac, macChunk);
                using (cipher)
                    cipher.Write(input);
                return new AttachmentDigest(cipher.TransmittedDigest!.Value, chunkMac is null ? null : chunkMac.ToArray(), macChunk);
            }
            finally
            {
                router.Complete();
            }
        });

        using var written = new MemoryStream();
        long offset = start == -1 ? length : start;
        await router.SkipToAsync(offset, stop.Token);
        if (chunkSize == 0)
        {
            using var empty = new CdnUploads.UploadChunk(router, 0, MediaType, offset);
            await empty.CopyToAsync(written, stop.Token);
            Assert.AreEqual(0L, written.Length);
            Assert.AreEqual(0L, router.Position);
            Assert.IsFalse(producer.IsCompleted);
            chunkSize = int.MaxValue;
        }
        else if (chunkSize == -1)
            chunkSize = checked((int)(length / 2));

        while (router.Position < length)
        {
            long position = router.Position;
            long count = Math.Min(length - position, chunkSize);
            using var chunk = new CdnUploads.UploadChunk(router, count, MediaType, position);
            Assert.AreEqual(count, chunk.Headers.ContentLength);
            long priorSize = written.Length;
            await chunk.CopyToAsync(written, stop.Token);
            Assert.AreEqual(count, written.Length - priorSize);
            Assert.AreEqual(position + count, router.Position);
            if (chunkSize == 300_000 && router.Position < length)
                Assert.IsFalse(producer.IsCompleted);
        }

        AttachmentDigest result = await producer;
        Assert.AreEqual(length, router.Position);
        Assert.AreEqual(length - offset, written.Length);
        Assert.IsTrue(expected.AsSpan((int)offset).SequenceEqual(written.ToArray()));
        AssertDigest(new AttachmentDigest(single.TransmittedDigest!.Value, expectedMac is null ? null : expectedMac.ToArray(), macChunk), result);
        Assert.IsTrue(SHA256.HashData(expected).AsSpan().SequenceEqual(result.Digest.Span));
    }

    /// <summary>Rejects a future chunk and a second attempt to write an already used chunk.</summary>
    [TestMethod]
    public async Task OriginalChunkOrder()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var router = new DigestingUploadStream(stop.Token);
        using var first = new CdnUploads.UploadChunk(router, 100_000, MediaType);
        using var second = new CdnUploads.UploadChunk(router, 100_000, MediaType, 100_000);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => second.CopyToAsync(Stream.Null, stop.Token));
        Assert.AreEqual(0L, router.Position);

        Task producer = Task.Run(() =>
        {
            try
            {
                router.Write(GetInput(100_000));
            }
            finally
            {
                router.Complete();
            }
        });
        await first.CopyToAsync(Stream.Null, stop.Token);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => first.CopyToAsync(Stream.Null, stop.Token));
        Assert.AreEqual(100_000L, router.Position);
        await producer;
    }

    /// <summary>Sends unencrypted input unchanged across 64,000-byte requests and digests all the bytes.</summary>
    [TestMethod]
    public async Task OriginalPlaintextChunks()
    {
        byte[] data = GetInput(250_000);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var router = new DigestingUploadStream(stop.Token);
        using var digesting = new NoCipherOutputStream(router, true);
        Task producer = Task.Run(() =>
        {
            try
            {
                using (digesting)
                    digesting.Write(data);
            }
            finally
            {
                router.Complete();
            }
        });
        using var wire = new MemoryStream();
        while (router.Position < data.LongLength)
        {
            long count = Math.Min(data.LongLength - router.Position, 64_000);
            using var chunk = new CdnUploads.UploadChunk(router, count, MediaType, router.Position);
            await chunk.CopyToAsync(wire, stop.Token);
        }
        await producer;
        CollectionAssert.AreEqual(data, wire.ToArray());
        CollectionAssert.AreEqual(SHA256.HashData(data), digesting.TransmittedDigest!.Value.ToArray());
    }

    /// <summary>Rejects negative and excessive lengths and offsets before sending any bytes.</summary>
    [TestMethod]
    public async Task OriginalChunkBounds()
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient cdn = ServiceApiTests.CreateHttpClient(fake);
        using var router = new DigestingUploadStream(fake.Token);
        var push = new PushServiceSocket(cdn, cdn, new Dictionary<uint, HttpClient> { [3] = cdn });
        var uploads = new CdnUploads(push);
        var location = new Uri("https://unused.invalid/resume");
        long length = AttachmentCipherStreamUtil.GetCiphertextLength(ReferenceLength);
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => uploads.WriteAsync(3, location, router, 0, length + 1, length));
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => uploads.WriteAsync(3, location, router, 0, -1, length));
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => uploads.WriteAsync(3, location, router, length, 1, length));
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => uploads.WriteAsync(3, location, router, length + 1, 1, length));
        await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(() => uploads.WriteAsync(3, location, router, -1, 1, length));
        Assert.AreEqual(0L, router.Position);
    }

    /// <summary>Cancels after one complete 100,000-byte body and leaves the digest unavailable.</summary>
    [TestMethod]
    public async Task OriginalCancellationBetweenChunks()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var router = new DigestingUploadStream(stop.Token);
        using var cipher = new AttachmentCipherOutputStream(router, GetInput(64), GetInput(16), leaveOpen: true);
        Task producer = Task.Run(() =>
        {
            try
            {
                using (cipher)
                    cipher.Write(GetInput(ReferenceLength));
            }
            finally
            {
                router.Complete();
            }
        });
        using var first = new CdnUploads.UploadChunk(router, 100_000, MediaType);
        await first.CopyToAsync(Stream.Null, stop.Token);
        Assert.AreEqual(100_000L, router.Position);
        using var second = new CdnUploads.UploadChunk(router, 100_000, MediaType, 100_000);
        await stop.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() => second.CopyToAsync(Stream.Null, stop.Token));
        await Assert.ThrowsAsync<OperationCanceledException>(() => producer);
        Assert.IsNull(cipher.TransmittedDigest);
        Assert.AreEqual(100_000L, router.Position);
    }
}
