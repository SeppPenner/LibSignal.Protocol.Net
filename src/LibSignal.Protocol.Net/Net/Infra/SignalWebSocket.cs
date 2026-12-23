// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws.rs and rust/net/infra/src/ws/connection.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalWebSocket(ClientWebSocket socket, HttpMessageInvoker invoker, int messageLimit) : IEnclaveTransport
{
    internal IReadOnlyDictionary<string, IEnumerable<string>> Headers =>
        socket.HttpResponseHeaders ?? new Dictionary<string, IEnumerable<string>>();

    internal HttpMessageInvoker? SharedHttp2Transport => socket.HttpStatusCode == HttpStatusCode.OK ? invoker : null;

    internal static async Task<SignalWebSocket> ConnectAsync(Uri uri, SignalSockets routes,
        SignalNetworkOptions network, IReadOnlyDictionary<string, string> headers, CancellationToken cancellationToken,
        bool useHttp2 = false)
    {
        if (uri.Scheme != "wss")
            throw new ArgumentException("A secure WebSocket URI is required.", nameof(uri));
        if (network.MaxWebSocketMessageBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(network), "The message size limit must be positive.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(network.ConnectTimeout);
        var socket = new ClientWebSocket();
        HttpMessageInvoker? invoker = null;
        try
        {
            socket.Options.CollectHttpResponseDetails = true;
            socket.Options.KeepAliveInterval = network.KeepAliveInterval;
            socket.Options.KeepAliveTimeout = network.KeepAliveTimeout;
            if (useHttp2)
            {
                socket.Options.HttpVersion = HttpVersion.Version20;
                socket.Options.HttpVersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
            }
            foreach (var header in headers)
                socket.Options.SetRequestHeader(header.Key, header.Value);

            invoker = new HttpMessageInvoker(routes.CreateHandler());
            await socket.ConnectAsync(uri, invoker, timeout.Token).ConfigureAwait(false);
            return new SignalWebSocket(socket, invoker, network.MaxWebSocketMessageBytes);
        }
        catch (Exception error)
        {
            HttpStatusCode status = socket.HttpStatusCode;
            var responseHeaders = socket.HttpResponseHeaders;
            socket.Dispose();
            invoker?.Dispose();
            if (status is not (0 or HttpStatusCode.SwitchingProtocols or HttpStatusCode.OK))
                throw new SignalUpgradeException(status, responseHeaders, error, requireConfirmation: useHttp2);
            if (error is OperationCanceledException && !cancellationToken.IsCancellationRequested)
                throw new TimeoutException("The WebSocket connection timed out.", error);
            throw;
        }
    }

    /// <inheritdoc/>
    public ValueTask SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default) =>
        socket.SendAsync(message, WebSocketMessageType.Binary, true, cancellationToken);

    /// <inheritdoc/>
    public async ValueTask<EnclaveFrame> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[8192];
        using var payload = new MemoryStream();
        while (true)
        {
            ValueWebSocketReceiveResult result = await socket.ReceiveAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (result.MessageType == WebSocketMessageType.Close)
                return new EnclaveFrame(result.MessageType, CloseCode: (ushort?)socket.CloseStatus,
                    CloseReason: socket.CloseStatusDescription);
            if (payload.Length + result.Count > messageLimit)
                throw new InvalidDataException("A WebSocket message exceeds the configured size limit.");
            payload.Write(buffer, 0, result.Count);
            if (result.EndOfMessage)
                return new EnclaveFrame(result.MessageType, payload.ToArray());
        }
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync()
    {
        socket.Dispose();
        invoker.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>The service returned an HTTP error during the WebSocket upgrade.</summary>
public sealed class SignalUpgradeException : IOException
{
    internal SignalUpgradeException(HttpStatusCode statusCode, IReadOnlyDictionary<string, IEnumerable<string>>? headers,
        Exception inner, bool requireConfirmation) : base($"The WebSocket upgrade failed with HTTP {(int)statusCode}.", inner)
    {
        StatusCode = statusCode;
        Headers = headers ?? new Dictionary<string, IEnumerable<string>>();
        IsServerRejection = !requireConfirmation ||
            Headers.Keys.Any(name => name.Equals("x-signal-timestamp", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The HTTP status code returned by the peer.</summary>
    public HttpStatusCode StatusCode { get; }

    /// <summary>The peer's HTTP response headers.</summary>
    public IReadOnlyDictionary<string, IEnumerable<string>> Headers { get; }

    /// <summary>Whether the upgrade error met the service's response confirmation rule.</summary>
    public bool IsServerRejection { get; }

    /// <summary>The server's retry delay in seconds, when supplied with a confirmed rejection.</summary>
    public ulong? RetryAfterSeconds
    {
        get
        {
            if (!IsServerRejection)
                return null;
            var value = Headers.FirstOrDefault(header => header.Key.Equals("retry-after", StringComparison.OrdinalIgnoreCase))
                .Value?.FirstOrDefault();
            return ulong.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out ulong seconds) ? seconds : null;
        }
    }
}
