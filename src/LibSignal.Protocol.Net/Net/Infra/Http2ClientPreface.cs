// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/http_client.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class Http2ClientPreface
{
    private static readonly byte[] Bytes = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();
    private readonly ConditionalWeakTable<SslStream, object> written = new();

    internal async ValueTask WriteAsync(SslStream stream, CancellationToken token)
    {
        await stream.WriteAsync(Bytes, token).ConfigureAwait(false);
        written.Add(stream, this);
    }

    internal void AttachTo(SocketsHttpHandler handler)
    {
        var previous = handler.PlaintextStreamFilter;
        handler.PlaintextStreamFilter = async (context, token) =>
        {
            Stream stream = previous is null ? context.PlaintextStream : await previous(context, token).ConfigureAwait(false);
            return context.NegotiatedHttpVersion == HttpVersion.Version20 &&
                context.PlaintextStream is SslStream tls && written.Remove(tls)
                ? new PrefaceAlreadySentStream(stream)
                : stream;
        };
    }

    private sealed class PrefaceAlreadySentStream(Stream stream) : Stream
    {
        private int consumed;

        private int ConsumePrefix(ReadOnlySpan<byte> buffer)
        {
            var waiting = Bytes.AsSpan(consumed);
            int count = Math.Min(waiting.Length, buffer.Length);
            if (!buffer[..count].SequenceEqual(waiting[..count]))
                throw new IOException("Unexpected bytes at the start of the HTTP/2 connection.");
            consumed += count;
            return count;
        }

        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            var remaining = buffer[ConsumePrefix(buffer)..];
            if (!remaining.IsEmpty)
                stream.Write(remaining);
        }

        /// <inheritdoc/>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var remaining = buffer[ConsumePrefix(buffer.Span)..];
            return remaining.IsEmpty ? ValueTask.CompletedTask : stream.WriteAsync(remaining, cancellationToken);
        }

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count) => stream.Read(buffer, offset, count);
        /// <inheritdoc/>
        public override int Read(Span<byte> buffer) => stream.Read(buffer);
        /// <inheritdoc/>
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            stream.ReadAsync(buffer, cancellationToken);
        /// <inheritdoc/>
        public override bool CanRead => stream.CanRead;
        /// <inheritdoc/>
        public override bool CanWrite => stream.CanWrite;
        /// <inheritdoc/>
        public override bool CanSeek => false;
        /// <inheritdoc/>
        public override long Length => throw new NotSupportedException();
        /// <inheritdoc/>
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        /// <inheritdoc/>
        public override void Flush() => stream.Flush();
        /// <inheritdoc/>
        public override Task FlushAsync(CancellationToken cancellationToken) => stream.FlushAsync(cancellationToken);
        /// <inheritdoc/>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        /// <inheritdoc/>
        public override void SetLength(long value) => throw new NotSupportedException();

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
