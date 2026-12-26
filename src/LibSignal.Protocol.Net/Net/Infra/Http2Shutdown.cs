// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/http_client.rs and rust/net/infra/src/ws.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class Http2Shutdown
{
    private const byte GoAwayFrameType = 7;
    private readonly TaskCompletionSource notified = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal Task Notification => notified.Task;

    internal void Attach(SocketsHttpHandler handler)
    {
        var filter = handler.PlaintextStreamFilter;
        handler.PlaintextStreamFilter = async (context, token) =>
        {
            Stream stream = filter is null ? context.PlaintextStream : await filter(context, token).ConfigureAwait(false);
            return context.NegotiatedHttpVersion == HttpVersion.Version20 ? new FrameObservingStream(stream, notified) : stream;
        };

        if (handler.ConnectCallback is { } connect)
        {
            handler.ConnectCallback = (context, token) => Notification.IsCompleted
                ? ValueTask.FromException<Stream>(new IOException("The HTTP/2 peer closed the connection to new streams."))
                : connect(context, token);
        }
    }

    private sealed class FrameObservingStream(Stream stream, TaskCompletionSource shutdown) : Stream
    {
        private readonly byte[] header = new byte[9];
        private int headerLength;
        private int payloadRemaining;
        private bool goAway;

        // The HTTP/2 handler validates and processes the frames. Observe complete inbound GOAWAY frames
        // before passing the bytes through so the owning WebSocket can react to the same transition.
        private void Observe(ReadOnlySpan<byte> bytes)
        {
            if (shutdown.Task.IsCompleted)
                return;
            while (!bytes.IsEmpty)
            {
                if (payloadRemaining > 0)
                {
                    int count = Math.Min(bytes.Length, payloadRemaining);
                    payloadRemaining -= count;
                    bytes = bytes[count..];
                    if (payloadRemaining == 0 && goAway)
                    {
                        shutdown.TrySetResult();
                        return;
                    }
                    continue;
                }

                int available = Math.Min(bytes.Length, header.Length - headerLength);
                bytes[..available].CopyTo(header.AsSpan(headerLength));
                headerLength += available;
                bytes = bytes[available..];
                if (headerLength != header.Length)
                    return;
                headerLength = 0;
                payloadRemaining = (header[0] << 16) | (header[1] << 8) | header[2];
                goAway = header[3] == GoAwayFrameType && payloadRemaining >= 8 &&
                    (BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(5)) & 0x7fff_ffff) == 0;
            }
        }

        /// <inheritdoc/>
        public override bool CanRead => stream.CanRead;
        /// <inheritdoc/>
        public override bool CanWrite => stream.CanWrite;
        /// <inheritdoc/>
        public override bool CanSeek => false;
        /// <inheritdoc/>
        public override long Length => throw new NotSupportedException();
        /// <inheritdoc/>
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <inheritdoc/>
        public override void Flush() => stream.Flush();
        /// <inheritdoc/>
        public override Task FlushAsync(CancellationToken cancellationToken) => stream.FlushAsync(cancellationToken);
        /// <inheritdoc/>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        /// <inheritdoc/>
        public override void SetLength(long value) => throw new NotSupportedException();
        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        /// <inheritdoc/>
        public override int Read(Span<byte> buffer)
        {
            int count = stream.Read(buffer);
            Observe(buffer[..count]);
            return count;
        }

        /// <inheritdoc/>
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int count = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            Observe(buffer.Span[..count]);
            return count;
        }

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count) => stream.Write(buffer, offset, count);
        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer) => stream.Write(buffer);
        /// <inheritdoc/>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            stream.WriteAsync(buffer, cancellationToken);

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                stream.Dispose();
            base.Dispose(disposing);
        }

        /// <inheritdoc/>
        public override async ValueTask DisposeAsync()
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            GC.SuppressFinalize(this);
        }
    }
}
