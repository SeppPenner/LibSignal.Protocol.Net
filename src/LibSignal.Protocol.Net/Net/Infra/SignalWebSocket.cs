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
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalWebSocket(ClientWebSocket socket, HttpMessageInvoker invoker, int messageLimit) : IChatTransport
{
    internal IReadOnlyDictionary<string, IEnumerable<string>> Headers =>
        socket.HttpResponseHeaders ?? new Dictionary<string, IEnumerable<string>>();

    internal HttpMessageInvoker? SharedHttp2Transport => socket.HttpStatusCode == HttpStatusCode.OK ? invoker : null;

    internal (IPAddress Target, IPAddress Local)? NetworkAddresses { get; private set; }
    internal Task? Http2Shutdown { get; private init; }

    internal bool IsDirect { get; private set; }
    internal SignalConnectionInfo? ConnectionInfo { get; private set; }
    private WebSocketIdleStream? IdleStream { get; init; }

    IReadOnlyDictionary<string, IEnumerable<string>> IChatTransport.Headers => Headers;
    (IPAddress Target, IPAddress Local)? IChatTransport.NetworkAddresses => NetworkAddresses;
    Task? IChatTransport.Http2Shutdown => Http2Shutdown;
    bool IChatTransport.IsDirect => IsDirect;
    SignalConnectionInfo? IChatTransport.ConnectionInfo => ConnectionInfo;
    Task IChatTransport.CloseOutputAsync(CancellationToken cancellationToken) => CloseOutputAsync(cancellationToken);

    internal static async Task<SignalWebSocket> ConnectAsync(Uri uri, SignalSockets routes,
        SignalNetworkOptions network, IReadOnlyDictionary<string, string> headers, CancellationToken cancellationToken,
        bool useHttp2 = false, IReadOnlyList<SignalCensorshipRoutes.Route>? configuredRoutes = null,
        bool usePreconnect = false, bool? requireConfirmation = null)
    {
        if (uri.Scheme != "wss")
            throw new ArgumentException("A secure WebSocket URI is required.", nameof(uri));
        if (network.MaxWebSocketMessageBytes <= 0)
            throw new ArgumentOutOfRangeException(nameof(network), "The message size limit must be positive.");
        network.WebSocketIdle?.Validate();

        using var deadline = new CancellationTokenSource(network.ConnectTimeout, network.TimeProvider);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        var tlsHandshake = new SemaphoreSlim(1);
        var upgrade = new SemaphoreSlim(1);
        var interfaceMonitor = new RouteInterfaceMonitor(network.TimeProvider, network.Routes);
        var providers = (configuredRoutes ?? SignalCensorshipRoutes.ForService(uri, network,
            () => RandomNumberGenerator.GetInt32(int.MaxValue))).Select(route =>
                (Func<CancellationToken, Task<RouteConnector.Candidate<SignalWebSocket>[]>>)(token => ResolveAsync(route, token)))
            .ToArray();
        try
        {
            return await RouteConnector.RaceAsync(providers, network.TimeProvider, network.Routes, timeout.Token,
                error => error is SignalUpgradeException { IsFatal: true },
                service: new RouteHistory.RouteKey(uri.IdnHost, uri.Port, ""),
                serviceHistory: network.Services,
                coolDownService: error => error is SignalUpgradeException upgrade && upgrade.CoolsDownService,
                diagnoseUntrustedCertificate: true).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new TimeoutException("The WebSocket connection timed out.", error);
        }

        async Task<RouteConnector.Candidate<SignalWebSocket>[]> ResolveAsync(SignalCensorshipRoutes.Route route,
            CancellationToken token)
        {
            var peers = await routes.ResolvePeersAsync(uri, route, token).ConfigureAwait(false);
            Uri connectUri = uri;
            IReadOnlyDictionary<string, string> connectHeaders = headers;
            if (route.DomainFront is { } front)
                connectUri = new UriBuilder(front.Address("wss", uri.AbsolutePath)) { Query = uri.Query }.Uri;
            if (route.HttpHost is { } httpHost)
                connectHeaders = new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase) { ["Host"] = httpHost };

            headers.TryGetValue("user-agent", out string? userAgent);
            return peers.Select(peer => new RouteConnector.Candidate<SignalWebSocket>(
                routes.RouteKey(uri, route, peer),
                stop => interfaceMonitor.ConnectAsync(peer.Address, attempt => ConnectAsync(peer, attempt), stop))).ToArray();

            async Task<SignalWebSocket> ConnectAsync(SignalSockets.Peer peer, CancellationToken attempt)
            {
                SignalSockets sockets = routes.ForPeer(peer);
                SocketsHttpHandler handler = sockets.CreateHandler(route, uri, userAgent, useHttp2, usePreconnect, tlsHandshake);
                var connectTransport = handler.ConnectCallback!;
                int upgradeState = 0;
                int upgradeAttempts = 0;
                handler.ConnectCallback = async (context, stop) =>
                {
                    if (Volatile.Read(ref upgradeState) != 2 && Interlocked.Increment(ref upgradeAttempts) != 1)
                        throw new IOException("The transport disconnected during the WebSocket upgrade.");
                    Stream stream = await connectTransport(context, stop).ConfigureAwait(false);
                    if (Volatile.Read(ref upgradeState) != 0)
                        return stream;
                    try
                    {
                        await upgrade.WaitAsync(stop).ConfigureAwait(false);
                        if (Interlocked.CompareExchange(ref upgradeState, 1, 0) != 0)
                            upgrade.Release();
                        return stream;
                    }
                    catch
                    {
                        await stream.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                };
                SignalWebSocket connected;
                try
                {
                    connected = await ConnectSingleAsync(connectUri, handler, network, connectHeaders, attempt,
                        useHttp2: route.UseHttp2(useHttp2), requireConfirmation: requireConfirmation ?? useHttp2).ConfigureAwait(false);
                }
                finally
                {
                    if (Interlocked.Exchange(ref upgradeState, 2) == 1)
                        upgrade.Release();
                }
                connected.IsDirect = (network.Proxy is null || route.BypassExplicitProxy) &&
                    route.Reflector is null && route.DomainFront is null;
                connected.ConnectionInfo = sockets.Describe(route, peer);
                if (sockets.LocalAddress is { } local)
                    connected.NetworkAddresses = (peer.Address, local);
                return connected;
            }
        }
    }

    internal static async Task PreconnectAsync(Uri uri, SignalSockets sockets, SignalNetworkOptions network,
        string userAgent, bool useHttp2, CancellationToken cancellationToken,
        IReadOnlyList<SignalCensorshipRoutes.Route>? configuredRoutes = null)
    {
        using var deadline = new CancellationTokenSource(network.ConnectTimeout, network.TimeProvider);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        var tlsHandshake = new SemaphoreSlim(1);
        var monitor = new RouteInterfaceMonitor(network.TimeProvider, network.Routes);
        var providers = (configuredRoutes ?? SignalCensorshipRoutes.ForService(uri, network,
            () => RandomNumberGenerator.GetInt32(int.MaxValue))).Select(route =>
                (Func<CancellationToken, Task<RouteConnector.Candidate<Preconnection>[]>>)(token => ResolveAsync(route, token)))
            .ToArray();
        try
        {
            Preconnection winner = await RouteConnector.RaceAsync(providers, network.TimeProvider, network.Routes,
                stop.Token,
                service: new RouteHistory.RouteKey(uri.IdnHost, uri.Port, ""), serviceHistory: network.Services,
                preconnecting: true).ConfigureAwait(false);
            network.Preconnected.Save(winner.Route, winner.Connection, winner.Established);
        }
        catch (OperationCanceledException error) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            throw new TimeoutException("The TLS preconnection timed out.", error);
        }

        async Task<RouteConnector.Candidate<Preconnection>[]> ResolveAsync(SignalCensorshipRoutes.Route route,
            CancellationToken token)
        {
            var peers = await sockets.ResolvePeersAsync(uri, route, token).ConfigureAwait(false);
            return peers.Select(peer => new RouteConnector.Candidate<Preconnection>(sockets.RouteKey(uri, route, peer),
                attempt => monitor.ConnectAsync(peer.Address, connect => OpenAsync(peer, connect), attempt))).ToArray();

            async Task<Preconnection> OpenAsync(SignalSockets.Peer peer, CancellationToken connect)
            {
                var connection = await sockets.ForPeer(peer)
                    .ConnectServiceTlsAsync(route, uri, userAgent, useHttp2, true, connect, tlsHandshake).ConfigureAwait(false);
                var savedRoute = new SignalSockets.TlsRoute(sockets.RouteKey(uri, route, peer), route.UseHttp2(useHttp2));
                return new Preconnection(savedRoute, connection, network.TimeProvider.GetTimestamp());
            }
        }
    }

    private sealed record Preconnection(SignalSockets.TlsRoute Route, SignalSockets.TlsConnection Connection, long Established)
        : IAsyncDisposable
    {
        /// <inheritdoc/>
        public ValueTask DisposeAsync() => Connection.DisposeAsync();
    }

    internal static async Task<SignalWebSocket> ConnectSingleAsync(Uri uri, SocketsHttpHandler handler,
        SignalNetworkOptions network, IReadOnlyDictionary<string, string> headers, CancellationToken token,
        bool useHttp2 = false, bool requireConfirmation = false, bool keepAlive = true)
    {
        var idleHandler = keepAlive && network.WebSocketIdle is { } idle
            ? new WebSocketUpgradeHandler(handler, idle, network.TimeProvider)
            : null;
        var socket = new ClientWebSocket();
        var invoker = new HttpMessageInvoker((HttpMessageHandler?)idleHandler ?? handler);
        try
        {
            const string extensionHeader = "Sec-WebSocket-Extensions";
            if (useHttp2 && headers.Keys.Any(name => name.Equals(extensionHeader, StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("WebSocket extensions cannot be configured on HTTP/2 upgrade requests.", nameof(headers));

            socket.Options.CollectHttpResponseDetails = true;
            socket.Options.KeepAliveInterval = keepAlive && idleHandler is null ? network.KeepAliveInterval : TimeSpan.Zero;
            if (keepAlive && idleHandler is null)
                socket.Options.KeepAliveTimeout = network.KeepAliveTimeout;
            var shutdown = useHttp2 ? new Http2Shutdown() : null;
            if (shutdown is not null)
            {
                shutdown.Attach(handler);
                socket.Options.HttpVersion = HttpVersion.Version20;
                socket.Options.HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact;
            }
            foreach (var header in headers)
                socket.Options.SetRequestHeader(header.Key, header.Value);

            await socket.ConnectAsync(uri, invoker, token).ConfigureAwait(false);
            if (useHttp2 && socket.HttpResponseHeaders is { } response &&
                response.Keys.Any(name => name.Equals(extensionHeader, StringComparison.OrdinalIgnoreCase)))
                throw new WebSocketException(WebSocketError.HeaderError, "The peer returned an unsolicited WebSocket extension.");
            WebSocketIdleStream? stream = idleHandler?.UpgradedStream;
            stream?.Start(socket);
            return new SignalWebSocket(socket, invoker, network.MaxWebSocketMessageBytes)
            {
                Http2Shutdown = shutdown?.Notification,
                IdleStream = stream,
            };
        }
        catch (Exception error)
        {
            HttpStatusCode status = socket.HttpStatusCode;
            var responseHeaders = socket.HttpResponseHeaders;
            socket.Dispose();
            invoker.Dispose();
            if (status is not (0 or HttpStatusCode.SwitchingProtocols or HttpStatusCode.OK))
                throw new SignalUpgradeException(status, responseHeaders, error, requireConfirmation, network.TimeProvider.GetUtcNow());
            throw;
        }
    }

    /// <inheritdoc/>
    public ValueTask SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default) =>
        SendAsync(message, WebSocketMessageType.Binary, cancellationToken);

    internal ValueTask SendAsync(ReadOnlyMemory<byte> message, WebSocketMessageType messageType,
        CancellationToken cancellationToken) => socket.SendAsync(message, messageType, true, cancellationToken);

    internal Task CloseOutputAsync(CancellationToken cancellationToken)
    {
        if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived))
            return Task.CompletedTask;
        IdleStream?.Stop();
        return socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", cancellationToken);
    }

    /// <inheritdoc/>
    public async ValueTask<EnclaveFrame> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[8192];
        using var payload = new MemoryStream();
        while (true)
        {
            ValueWebSocketReceiveResult result;
            try
            {
                result = await socket.ReceiveAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception error) when (!cancellationToken.IsCancellationRequested &&
                IdleStream?.Terminal is { } terminal && error is ObjectDisposedException or OperationCanceledException or WebSocketException)
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(terminal);
                throw;
            }
            catch (OperationCanceledException error) when (!cancellationToken.IsCancellationRequested &&
                error.InnerException is AggregateException causes && causes.InnerExceptions.Any(
                    cause => cause is WebSocketException { WebSocketErrorCode: WebSocketError.Faulted }))
            {
                throw new TimeoutException("The WebSocket peer did not respond to a keepalive ping.", error);
            }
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
        Exception inner, bool requireConfirmation, DateTimeOffset? receivedAt = null) : base($"The WebSocket upgrade failed with HTTP {(int)statusCode}.", inner)
    {
        StatusCode = statusCode;
        ReceivedAt = receivedAt ?? DateTimeOffset.UtcNow;
        Headers = headers ?? new Dictionary<string, IEnumerable<string>>();
        IsServerRejection = !requireConfirmation ||
            Headers.Keys.Any(name => name.Equals(SignalServiceEndpoint.ChatConfirmationHeader, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The HTTP status code returned by the peer.</summary>
    public HttpStatusCode StatusCode { get; }

    /// <summary>The peer's HTTP response headers.</summary>
    public IReadOnlyDictionary<string, IEnumerable<string>> Headers { get; }

    /// <summary>The configured clock time at which the upgrade response was observed.</summary>
    public DateTimeOffset ReceivedAt { get; }

    /// <summary>Whether the upgrade error met the service's response confirmation rule.</summary>
    public bool IsServerRejection { get; }

    /// <summary>The chat connection failure classification for this upgrade response.</summary>
    public ChatFailureKind Kind => !IsServerRejection ? ChatFailureKind.Transport :
        RetryAfterSeconds is not null ? ChatFailureKind.RetryLater : (int)StatusCode switch
        {
            403 => ChatFailureKind.DeviceDeregistered,
            499 => ChatFailureKind.AppExpired,
            _ => ChatFailureKind.Transport,
        };

    internal bool IsFatal => IsServerRejection &&
        ((int)StatusCode is (>= 400 and < 500) or 508 || RetryAfterSeconds is not null);

    internal bool CoolsDownService => IsServerRejection &&
        ((int)StatusCode is 429 or 499 or 508 || RetryAfterSeconds is not null);

    /// <summary>The server's retry delay in seconds, when supplied with a confirmed rejection.</summary>
    public ulong? RetryAfterSeconds
    {
        get
        {
            if (!IsServerRejection)
                return null;
            var value = Headers.FirstOrDefault(header => header.Key.Equals("retry-after", StringComparison.OrdinalIgnoreCase))
                .Value?.FirstOrDefault();
            return uint.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out uint seconds) ? seconds : null;
        }
    }
}
