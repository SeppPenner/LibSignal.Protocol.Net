// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws/connection.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class WebSocketIdleStream(Stream inner, SignalWebSocketIdleOptions options, TimeProvider clock) : Stream
{
    private readonly CancellationTokenSource stop = new();
    private readonly SemaphoreSlim writer = new(1);
    private readonly FrameProgress inbound = new(masked: false);
    private readonly FrameProgress outbound = new(masked: true);
    private TaskCompletionSource? completingFrame;
    private long heardAt;
    private long sentAt;
    private long pingedAt;
    private byte pingId;
    private Exception? terminal;
    private int disposed;

    internal Exception? Terminal => Volatile.Read(ref terminal);

    internal void Start(WebSocket socket)
    {
        heardAt = sentAt = pingedAt = clock.GetTimestamp();
        CancellationToken token = stop.Token;
        _ = RunAsync(socket, SendPingsAsync, token);
        _ = RunAsync(socket, WatchPeerAsync, token);
    }

    internal void Stop() => stop.Cancel();

    private async Task RunAsync(WebSocket socket, Func<CancellationToken, Task> watch, CancellationToken token)
    {
        try
        {
            await watch(token).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or TimeoutException or OperationCanceledException
            or ObjectDisposedException or HttpRequestException or WebSocketException)
        {
            if (!token.IsCancellationRequested && Interlocked.CompareExchange(ref terminal, error, null) is null)
                socket.Abort();
        }
    }

    private async Task WatchPeerAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TimeSpan remaining = Remaining(options.RemoteDisconnectTimeout, Volatile.Read(ref heardAt));
            if (remaining <= TimeSpan.Zero)
                throw new TimeoutException("The WebSocket peer exceeded the remote idle timeout.");
            await DelayAsync(remaining, token).ConfigureAwait(false);
        }
    }

    private TimeSpan PingDelay() => Min(
        Remaining(options.LocalPingInterval, Volatile.Read(ref sentAt)),
        Remaining(options.RemotePingInterval, Math.Max(Volatile.Read(ref heardAt), Volatile.Read(ref pingedAt))));

    private async Task SendPingsAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TimeSpan remaining = PingDelay();
            if (remaining > TimeSpan.Zero)
            {
                await DelayAsync(remaining, token).ConfigureAwait(false);
                continue;
            }

            Task? pendingWrite = null;
            await writer.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (!outbound.AtBoundary)
                    pendingWrite = (completingFrame ??= new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
                else if (PingDelay() <= TimeSpan.Zero)
                {
                    byte[] frame = new byte[7];
                    frame[0] = 0x89;
                    frame[1] = 0x81;
                    RandomNumberGenerator.Fill(frame.AsSpan(2, 4));
                    frame[6] = (byte)(unchecked(++pingId) ^ frame[2]);
                    long now = clock.GetTimestamp();
                    Volatile.Write(ref sentAt, now);
                    Volatile.Write(ref pingedAt, now);
                    await inner.WriteAsync(frame, token).ConfigureAwait(false);
                    await inner.FlushAsync(token).ConfigureAwait(false);
                }
            }
            finally
            {
                writer.Release();
            }
            if (pendingWrite is not null)
                await pendingWrite.WaitAsync(token).ConfigureAwait(false);
        }
    }

    private TimeSpan Remaining(TimeSpan interval, long from) => interval == Timeout.InfiniteTimeSpan
        ? TimeSpan.MaxValue
        : interval - clock.GetElapsedTime(from);

    private Task DelayAsync(TimeSpan interval, CancellationToken token) =>
        Task.Delay(Min(interval, TimeSpan.FromDays(1)), clock, token);

    private static TimeSpan Min(TimeSpan first, TimeSpan second) => first < second ? first : second;

    /// <inheritdoc/>
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int count = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        RecordRead(buffer.Span[..count]);
        return count;
    }

    /// <inheritdoc/>
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        await writer.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            RecordWrite(buffer.Span);
        }
        finally
        {
            writer.Release();
        }
    }

    private void RecordRead(ReadOnlySpan<byte> buffer)
    {
        if (inbound.Advance(buffer))
            Volatile.Write(ref heardAt, clock.GetTimestamp());
    }

    private void RecordWrite(ReadOnlySpan<byte> buffer)
    {
        if (outbound.Advance(buffer))
            Volatile.Write(ref sentAt, clock.GetTimestamp());
        if (outbound.AtBoundary && completingFrame is { } pending)
        {
            completingFrame = null;
            pending.TrySetResult();
        }
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count)
    {
        int read = inner.Read(buffer, offset, count);
        RecordRead(buffer.AsSpan(offset, read));
        return read;
    }

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count)
    {
        writer.Wait();
        try
        {
            inner.Write(buffer, offset, count);
            RecordWrite(buffer.AsSpan(offset, count));
        }
        finally
        {
            writer.Release();
        }
    }

    /// <inheritdoc/>
    public override bool CanRead => inner.CanRead;
    /// <inheritdoc/>
    public override bool CanWrite => inner.CanWrite;
    /// <inheritdoc/>
    public override bool CanSeek => false;
    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException();
    /// <inheritdoc/>
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    /// <inheritdoc/>
    public override void Flush()
    {
        writer.Wait();
        try
        {
            inner.Flush();
        }
        finally
        {
            writer.Release();
        }
    }

    /// <inheritdoc/>
    public override async Task FlushAsync(CancellationToken cancellationToken)
    {
        await writer.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await inner.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            writer.Release();
        }
    }
    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref disposed, 1) == 0)
        {
            Stop();
            inner.Dispose();
        }
        base.Dispose(disposing);
    }

    private sealed class FrameProgress(bool masked)
    {
        private readonly byte[] header = new byte[14];
        private int filled;
        private ulong remaining;
        private bool recordsActivity;
        internal bool AtBoundary => filled == 0 && remaining == 0;

        internal bool Advance(ReadOnlySpan<byte> bytes)
        {
            bool completed = false;
            while (!bytes.IsEmpty)
            {
                if (remaining == 0)
                {
                    int headerSize = filled < 2 ? 2 : 2 + ExtendedSize(header[1]) + (masked ? 4 : 0);
                    int copied = Math.Min(bytes.Length, headerSize - filled);
                    bytes[..copied].CopyTo(header.AsSpan(filled));
                    bytes = bytes[copied..];
                    filled += copied;
                    if (filled < 2 || filled < 2 + ExtendedSize(header[1]) + (masked ? 4 : 0))
                        continue;

                    int opcode = header[0] & 15;
                    recordsActivity = (header[0] & 0x80) != 0 && (!masked || opcode is 0 or 1 or 2);
                    remaining = (header[1] & 127) switch
                    {
                        126 => BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(2)),
                        127 => BinaryPrimitives.ReadUInt64BigEndian(header.AsSpan(2)),
                        int payloadSize => (ulong)payloadSize,
                    };
                    filled = 0;
                }

                int received = (int)Math.Min(remaining, (ulong)bytes.Length);
                bytes = bytes[received..];
                remaining -= (uint)received;
                if (remaining == 0)
                    completed |= recordsActivity;
            }
            return completed;
        }

        private static int ExtendedSize(byte flags) => (flags & 127) switch { 126 => 2, 127 => 8, _ => 0 };
    }
}
