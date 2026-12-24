// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/http/DigestingUploadStream.kt
// and DigestingRequestBody.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace LibSignal.Service;

internal sealed class DigestingUploadStream(CancellationToken producerToken) : Stream
{
    private const int BlockSize = 16 * 1024;
    private readonly Channel<byte[]> blocks = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(2)
    {
        SingleReader = true,
        SingleWriter = true
    });
    private ReadOnlyMemory<byte> remainder;
    private long position;

    /// <inheritdoc/>
    public override bool CanRead => true;

    /// <inheritdoc/>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override bool CanWrite => true;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc/>
    public override long Position
    {
        get => position;
        set => throw new NotSupportedException();
    }

    internal void Complete(Exception? error = null) => blocks.Writer.TryComplete(error);

    internal async Task SkipToAsync(long offset, CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(offset, position);
        byte[] buffer = new byte[BlockSize];
        while (position < offset)
        {
            int length = (int)Math.Min(offset - position, buffer.Length);
            await ReadExactlyAsync(buffer.AsMemory(0, length), token).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    /// <inheritdoc/>
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            producerToken.ThrowIfCancellationRequested();
            int length = Math.Min(BlockSize, buffer.Length);
            byte[] block = buffer[..length].ToArray();
            if (!blocks.Writer.TryWrite(block))
                blocks.Writer.WriteAsync(block, producerToken).AsTask().GetAwaiter().GetResult();
            buffer = buffer[length..];
        }
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count), producerToken).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc/>
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (buffer.IsEmpty)
            return 0;

        if (remainder.IsEmpty)
        {
            if (!await blocks.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                return 0;
            if (!blocks.Reader.TryRead(out byte[]? block))
                throw new InvalidOperationException("The attachment upload stream supports a single reader.");
            remainder = block;
        }

        int length = Math.Min(remainder.Length, buffer.Length);
        remainder[..length].CopyTo(buffer);
        remainder = remainder[length..];
        position += length;
        return length;
    }

    /// <inheritdoc/>
    public override void Flush() { }

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();
}
