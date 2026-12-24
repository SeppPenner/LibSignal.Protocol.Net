// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/DigestingOutputStream.java,
// NoCipherOutputStream.java and SkippingOutputStream.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;

namespace LibSignal.Service.Crypto;

/// <summary>Writes bytes to an underlying stream and computes their SHA-256 digest.</summary>
public class DigestingOutputStream : Stream
{
    private readonly Stream output;
    private readonly bool leaveOpen;
    private readonly IncrementalHash digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private bool disposed;
    private bool failed;

    /// <summary>Wraps a writable stream.</summary>
    public DigestingOutputStream(Stream output, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(output);
        if (!output.CanWrite)
            throw new ArgumentException("Expected a writable stream.", nameof(output));
        this.output = output;
        this.leaveOpen = leaveOpen;
    }

    /// <summary>Gets the SHA-256 digest after successful disposal.</summary>
    public ReadOnlyMemory<byte>? TransmittedDigest { get; private set; }

    /// <summary>Gets the number of bytes written to the underlying stream.</summary>
    public long TotalBytesWritten { get; private set; }

    /// <inheritdoc/>
    public override bool CanRead => false;

    /// <inheritdoc/>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override bool CanWrite => !disposed && !failed && output.CanWrite;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    /// <inheritdoc/>
    public override void Flush()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        output.Flush();
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    public sealed override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    /// <inheritdoc/>
    public sealed override void Write(ReadOnlySpan<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (failed)
            throw new IOException("The output stream failed on an earlier write.");
        try
        {
            WriteCore(buffer);
        }
        catch
        {
            failed = true;
            throw;
        }
    }

    /// <inheritdoc/>
    public sealed override void WriteByte(byte value) => Write(new ReadOnlySpan<byte>(in value));

    /// <summary>Writes the outgoing bytes and updates the digest.</summary>
    protected void WriteTransmitted(ReadOnlySpan<byte> buffer)
    {
        output.Write(buffer);
        digest.AppendData(buffer);
        TotalBytesWritten += buffer.Length;
    }

    /// <summary>Processes the supplied input bytes.</summary>
    protected virtual void WriteCore(ReadOnlySpan<byte> buffer) => WriteTransmitted(buffer);

    /// <summary>Writes any buffered bytes or trailer before finalizing the digest.</summary>
    protected virtual void Finish() { }

    internal void Abort() => failed = true;

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing && !disposed)
        {
            disposed = true;
            try
            {
                if (!failed)
                {
                    Finish();
                    if (leaveOpen)
                        output.Flush();
                    TransmittedDigest = digest.GetHashAndReset();
                }
            }
            finally
            {
                digest.Dispose();
                if (!leaveOpen)
                    output.Dispose();
            }
        }
        base.Dispose(disposing);
    }
}

/// <summary>Computes the transmitted digest of data that is already encrypted.</summary>
public sealed class NoCipherOutputStream : DigestingOutputStream
{
    /// <summary>Wraps the destination for already encrypted bytes.</summary>
    public NoCipherOutputStream(Stream output, bool leaveOpen = false) : base(output, leaveOpen) { }
}

/// <summary>Discards a prefix written to the stream and passes through the remaining bytes.</summary>
public sealed class SkippingOutputStream : DigestingOutputStream
{
    private long remaining;

    /// <summary>Wraps an output stream and discards the first <paramref name="toSkip"/> bytes.</summary>
    public SkippingOutputStream(Stream output, long toSkip, bool leaveOpen = false) : base(output, leaveOpen)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(toSkip);
        remaining = toSkip;
    }

    /// <inheritdoc/>
    protected override void WriteCore(ReadOnlySpan<byte> buffer)
    {
        int skip = (int)Math.Min(remaining, buffer.Length);
        remaining -= skip;
        if (skip < buffer.Length)
            WriteTransmitted(buffer[skip..]);
    }
}
