// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/tcp_ssl/proxy/reflector.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalReflectorStream(SignalWebSocket socket, IPAddress? localAddress) : Stream
{
    private const int MaxFrameSize = 64 * 1024;
    private ReadOnlyMemory<byte> remaining;
    private volatile bool closed;
    private volatile bool failed;
    internal IPAddress? LocalAddress => localAddress;

    internal static async ValueTask<SignalReflectorStream> ConnectAsync(SignalCensorshipRoutes.Front front, string targetHost,
        int targetPort, string? userAgent, SignalNetworkOptions options, IPAddress? address, CancellationToken token)
    {
        var headers = UpgradeHeaders(front, targetHost, targetPort, userAgent);
        Uri uri = front.Address("wss", "");
        var outer = new SignalSockets(options, [], fixedAddress: address);
        try
        {
            SignalWebSocket connected = await SignalWebSocket.ConnectSingleAsync(uri,
                outer.CreateHandler(new SignalCensorshipRoutes.Route(front), uri), options, headers, token, keepAlive: false).ConfigureAwait(false);
            return new SignalReflectorStream(connected, outer.LocalAddress);
        }
        catch (SignalUpgradeException error)
        {
            throw new IOException("The reflector proxy rejected its WebSocket upgrade.", error);
        }
    }

    internal static IReadOnlyDictionary<string, string> UpgradeHeaders(SignalCensorshipRoutes.Front front,
        string targetHost, int targetPort, string? userAgent)
    {
        string authority = targetHost.Contains(':', StringComparison.Ordinal) ? $"[{targetHost}]" : targetHost;
        if (targetPort != 443)
            authority = string.Create(CultureInfo.InvariantCulture, $"{authority}:{targetPort}");
        return new Dictionary<string, string>
        {
            ["Host"] = front.HttpHost,
            ["x-signal-host"] = authority,
            ["User-Agent"] = userAgent ?? "LibSignal.Protocol.Net libsignal/0.110.0",
        };
    }

    /// <inheritdoc/>
    public override bool CanRead => true;
    /// <inheritdoc/>
    public override bool CanWrite => true;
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
    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc/>
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (failed)
            throw new IOException("The reflector stream has failed.");
        if (buffer.IsEmpty || closed)
            return 0;
        try
        {
            while (remaining.IsEmpty)
            {
                EnclaveFrame frame = await socket.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                if (frame.Type == WebSocketMessageType.Close)
                {
                    closed = true;
                    return 0;
                }
                if (frame.Type != WebSocketMessageType.Binary)
                    throw new InvalidDataException("The reflector stream received a non-binary frame.");
                remaining = frame.Payload;
            }
            int count = Math.Min(remaining.Length, buffer.Length);
            remaining[..count].CopyTo(buffer);
            remaining = remaining[count..];
            return count;
        }
        catch (InvalidDataException)
        {
            failed = true;
            throw;
        }
        catch (Exception error) when (error is IOException or WebSocketException)
        {
            failed = true;
            throw new IOException("The reflector stream could not read data.", error);
        }
    }

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    /// <inheritdoc/>
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (failed || closed)
            throw new IOException("The reflector stream has closed.");
        try
        {
            while (!buffer.IsEmpty)
            {
                int count = Math.Min(buffer.Length, MaxFrameSize);
                await socket.SendAsync(buffer[..count], cancellationToken).ConfigureAwait(false);
                buffer = buffer[count..];
            }
        }
        catch (Exception error) when (error is IOException or WebSocketException)
        {
            failed = true;
            throw new IOException("The reflector stream could not write data.", error);
        }
    }

    /// <inheritdoc/>
    public override void Flush()
    {
        if (failed)
            throw new IOException("The reflector stream has failed.");
    }

    /// <inheritdoc/>
    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
            return Task.FromCanceled(cancellationToken);
        return failed ? Task.FromException(new IOException("The reflector stream has failed.")) : Task.CompletedTask;
    }
    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
            socket.DisposeAsync().GetAwaiter().GetResult();
        base.Dispose(disposing);
    }
}
