// Copyright 2024-2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/DigestValidatingInputStream.kt
// and MacValidatingInputStream.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;

namespace LibSignal.Service.Crypto;

/// <summary>Reads underlying bytes and validates an integrity check at end of stream.</summary>
public abstract class ValidatingInputStream : Stream
{
    private readonly Stream input;
    private readonly bool leaveOpen;
    private bool disposed;
    private bool validated;

    /// <summary>Wraps the input and optionally leaves it open on disposal.</summary>
    protected ValidatingInputStream(Stream input, bool leaveOpen)
    {
        this.input = input ?? throw new ArgumentNullException(nameof(input));
        this.leaveOpen = leaveOpen;
    }

    /// <summary>Whether the stream reached the validation step.</summary>
    public bool ValidationAttempted { get; private set; }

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
    public override void Flush() { }

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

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
        if (ValidationAttempted && !validated)
            throw new CryptographicException("Stream integrity verification failed.");
        if (buffer.IsEmpty || validated)
            return 0;
        int read = input.Read(buffer);
        if (read > 0)
        {
            Append(buffer[..read]);
            return read;
        }
        ValidationAttempted = true;
        Validate();
        validated = true;
        return 0;
    }

    /// <summary>Adds the bytes read from the underlying stream to the integrity state.</summary>
    protected abstract void Append(ReadOnlySpan<byte> bytes);

    /// <summary>Verifies the completed integrity state.</summary>
    protected abstract void Validate();

    /// <summary>Disposes the integrity state.</summary>
    protected abstract void Release();

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !disposed)
        {
            disposed = true;
            Release();
            if (!leaveOpen)
                input.Dispose();
        }
        base.Dispose(disposing);
    }
}

/// <summary>Checks an out-of-band digest when the stream is read to completion.</summary>
public sealed class DigestValidatingInputStream : ValidatingInputStream
{
    private readonly IncrementalHash digest;
    private readonly byte[] expected;

    /// <summary>Wraps the input with a digest check, using SHA-256 by default.</summary>
    public DigestValidatingInputStream(Stream input, ReadOnlySpan<byte> expectedDigest, HashAlgorithmName? algorithm = null,
        bool leaveOpen = false) : base(input, leaveOpen)
    {
        expected = expectedDigest.ToArray();
        digest = IncrementalHash.CreateHash(algorithm ?? HashAlgorithmName.SHA256);
    }

    /// <inheritdoc/>
    protected override void Append(ReadOnlySpan<byte> bytes) => digest.AppendData(bytes);

    /// <inheritdoc/>
    protected override void Validate()
    {
        if (!CryptographicOperations.FixedTimeEquals(digest.GetHashAndReset(), expected))
            throw new CryptographicException("Stream digest does not match.");
    }

    /// <inheritdoc/>
    protected override void Release() => digest.Dispose();
}

/// <summary>Verifies a trailing HMAC-SHA256 at end of stream and includes the trailer in the bytes read.</summary>
public sealed class MacValidatingInputStream : ValidatingInputStream
{
    private readonly IncrementalHash mac;
    private readonly byte[] tail = new byte[32];
    private int tailCount;

    /// <summary>Wraps a stream containing payload bytes followed by a 32-byte HMAC-SHA256.</summary>
    public MacValidatingInputStream(Stream input, ReadOnlySpan<byte> key, bool leaveOpen = false) : base(input, leaveOpen) =>
        mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);

    /// <inheritdoc/>
    protected override void Append(ReadOnlySpan<byte> bytes)
    {
        int fromTail = Math.Clamp(bytes.Length - (tail.Length - tailCount), 0, tailCount);
        if (fromTail != 0)
        {
            mac.AppendData(tail.AsSpan(0, fromTail));
            tail.AsSpan(fromTail, tailCount - fromTail).CopyTo(tail);
            tailCount -= fromTail;
        }
        int fromInput = Math.Max(0, bytes.Length - (tail.Length - tailCount));
        mac.AppendData(bytes[..fromInput]);
        bytes[fromInput..].CopyTo(tail.AsSpan(tailCount));
        tailCount += bytes.Length - fromInput;
    }

    /// <inheritdoc/>
    protected override void Validate()
    {
        if (tailCount != tail.Length)
            throw new CryptographicException($"Stream ended before MAC could be read. Expected {tail.Length} bytes, got {tailCount}");
        if (!CryptographicOperations.FixedTimeEquals(mac.GetHashAndReset(), tail))
            throw new CryptographicException("MAC validation failed!");
    }

    /// <inheritdoc/>
    protected override void Release() => mac.Dispose();
}
