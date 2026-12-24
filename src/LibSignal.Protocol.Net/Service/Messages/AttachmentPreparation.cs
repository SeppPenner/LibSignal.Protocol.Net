// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/AttachmentUploader.kt
// and api/crypto/AttachmentCipherOutputStream.kt (Signal-Android v8.40.2), and rust/media/src/sanitize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Threading;
using LibSignal.Media;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;

namespace LibSignal.Service.Messages;

/// <summary>Prepares local attachments for upload by sanitizing supported media before padding and encryption.</summary>
public static class AttachmentPreparation
{
    /// <summary>
    /// Sanitizes MP4 or WebP content of the declared media type, applies attachment padding, and writes
    /// authenticated ciphertext. The destination and optional incremental digest stream remain open.
    /// </summary>
    public static (long PlaintextSize, AttachmentDigest Digest) EncryptForUpload(SignalServiceAttachmentStream attachment,
        Stream destination, ReadOnlySpan<byte> key, Stream? incrementalDigestOutput = null, uint? cumulativeMdatBoxSize = null,
        ReadOnlySpan<byte> iv = default, CancellationToken cancellationToken = default) =>
        EncryptForUpload(attachment, destination, key, incrementalDigestOutput, cumulativeMdatBoxSize, iv, null, cancellationToken);

    internal static (long PlaintextSize, AttachmentDigest Digest) EncryptForUpload(SignalServiceAttachmentStream attachment,
        Stream destination, ReadOnlySpan<byte> key, Stream? incrementalDigestOutput, uint? cumulativeMdatBoxSize,
        ReadOnlySpan<byte> iv, Action<long>? onCiphertextLength, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentOutOfRangeException.ThrowIfNotEqual(key.Length, AttachmentCipherOutputStream.KeySize, nameof(key));
        if (incrementalDigestOutput is not null &&
            (!incrementalDigestOutput.CanWrite || ReferenceEquals(incrementalDigestOutput, destination)))
            throw new ArgumentException("Expected a separate writable digest stream.", nameof(incrementalDigestOutput));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(attachment.CancellationToken, cancellationToken);
        stop.Token.ThrowIfCancellationRequested();
        var type = attachment.ContentType;
        bool mp4 = string.Equals(type, "video/mp4", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(type, "audio/mp4", StringComparison.OrdinalIgnoreCase);
        bool webp = string.Equals(type, "image/webp", StringComparison.OrdinalIgnoreCase);
        var input = attachment.Input;
        using Stream? snapshot = (mp4 || webp) && !input.CanSeek
            ? new FileStream(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()), FileMode.CreateNew,
                FileAccess.ReadWrite, FileShare.None, 64 * 1024, FileOptions.DeleteOnClose)
            : null;
        if (snapshot is not null)
        {
            CopyExact(input, snapshot, attachment.Length, null, stop.Token);
            snapshot.Position = 0;
            input = snapshot;
        }

        long start = input.CanSeek ? input.Position : 0;
        long dataOffset = start;
        long dataLength = attachment.Length;
        ReadOnlyMemory<byte> metadata = default;
        if (mp4)
        {
            var result = Mp4Sanitizer.Sanitize(input, attachment.Length, cumulativeMdatBoxSize);
            if (result.Metadata is { } replacement)
            {
                metadata = replacement;
                dataOffset = checked(start + result.Data.Offset);
                dataLength = result.Data.Length;
            }
        }
        else if (webp)
        {
            if (input.Length - start != dataLength)
                throw new InvalidDataException("The WebP length must match the attachment length.");
            WebpSanitizer.Sanitize(input);
        }

        if (input.CanSeek)
            input.Position = dataOffset;
        long plaintextSize = checked((long)metadata.Length + dataLength);
        long paddedSize = PaddingInputStream.GetPaddedSize(plaintextSize);
        long ciphertextLength = AttachmentCipherStreamUtil.GetCiphertextLength(paddedSize);
        onCiphertextLength?.Invoke(ciphertextLength);
        int chunkSize = incrementalDigestOutput is null ? 0 : IncrementalMac.CalculateChunkSize((ulong)ciphertextLength);
        using var macs = incrementalDigestOutput is null ? null : new MemoryStream();
        var cipher = new AttachmentCipherOutputStream(destination, key, iv, leaveOpen: true,
            incrementalDigestOutput: macs, incrementalMacChunkSize: chunkSize);
        using (cipher)
        {
            try
            {
                for (int offset = 0; offset < metadata.Length;)
                {
                    stop.Token.ThrowIfCancellationRequested();
                    int count = Math.Min(8192, metadata.Length - offset);
                    cipher.Write(metadata.Span.Slice(offset, count));
                    offset += count;
                }
                CopyExact(input, cipher, dataLength, attachment.Progress, stop.Token);
                Span<byte> padding = stackalloc byte[4096];
                padding.Clear();
                for (long remaining = paddedSize - plaintextSize; remaining > 0;)
                {
                    stop.Token.ThrowIfCancellationRequested();
                    int count = (int)Math.Min(padding.Length, remaining);
                    cipher.Write(padding[..count]);
                    remaining -= count;
                }
            }
            catch
            {
                cipher.Abort();
                throw;
            }
        }

        if (macs is null)
            return (plaintextSize, new AttachmentDigest(cipher.TransmittedDigest!.Value, null, 0));
        macs.WriteTo(incrementalDigestOutput!);
        return (plaintextSize, new AttachmentDigest(cipher.TransmittedDigest!.Value, macs.ToArray(), chunkSize));
    }

    private static void CopyExact(Stream input, Stream output, long length, IProgress<long>? progress, CancellationToken token)
    {
        Span<byte> buffer = stackalloc byte[8192];
        long copied = 0;
        while (copied < length)
        {
            token.ThrowIfCancellationRequested();
            int count = (int)Math.Min(buffer.Length, length - copied);
            input.ReadExactly(buffer[..count]);
            output.Write(buffer[..count]);
            copied += count;
            progress?.Report(copied);
        }
    }
}
