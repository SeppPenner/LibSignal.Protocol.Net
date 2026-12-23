// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/crypto/PaddingInputStream.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;

namespace LibSignal.Service.Crypto;

/// <summary>Appends zero bytes to an attachment to reach the next padding bucket.</summary>
public sealed class PaddingInputStream : Stream
{
    private const long MinimumPaddedSize = 541;
    private const double PaddingFactor = 1.05;
    private readonly Stream input;
    private readonly bool leaveOpen;
    private long paddingRemaining;
    private bool disposed;
    private bool atEnd;

    /// <summary>Wraps the attachment source with padding for its known plaintext size.</summary>
    public PaddingInputStream(Stream input, long plaintextLength, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        this.input = input;
        this.leaveOpen = leaveOpen;
        paddingRemaining = GetPaddedSize(plaintextLength) - plaintextLength;
    }

    /// <summary>Returns the attachment's padded byte length.</summary>
    public static long GetPaddedSize(long size)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(size);
        return Math.Max(MinimumPaddedSize, Bucket(Math.Ceiling(Math.Log(size) / Math.Log(PaddingFactor))));
    }

    /// <summary>Returns the largest plaintext length that fits the given padding budget, or zero when no bucket fits.</summary>
    public static long GetMaxUnpaddedSize(long maxPaddedSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxPaddedSize);
        if (maxPaddedSize < MinimumPaddedSize)
            return 0;
        double exponent = Math.Floor(Math.Log(maxPaddedSize) / Math.Log(PaddingFactor));
        long next = Bucket(exponent + 1);
        return next <= maxPaddedSize ? next : Math.Max(MinimumPaddedSize, Bucket(exponent));
    }

    private static long Bucket(double exponent)
    {
        double size = Math.Floor(Math.Pow(PaddingFactor, exponent));
        return size >= long.MaxValue ? long.MaxValue : (long)size;
    }

    /// <inheritdoc/>
    public override bool CanRead => !disposed && input.CanRead;

    /// <inheritdoc/>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override bool CanWrite => false;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    /// <inheritdoc/>
    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (buffer.IsEmpty)
            return 0;
        if (!atEnd)
        {
            int count = input.Read(buffer);
            if (count != 0)
                return count;
            atEnd = true;
        }

        int padding = (int)Math.Min(buffer.Length, paddingRemaining);
        buffer[..padding].Clear();
        paddingRemaining -= padding;
        return padding;
    }

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void Flush() { }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !disposed)
        {
            disposed = true;
            if (!leaveOpen)
                input.Dispose();
        }
        base.Dispose(disposing);
    }
}
