// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/http_client.rs and rust/net/infra/src/route/http.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalHttpServiceHandler(SignalSockets sockets, SignalNetworkOptions options, Uri service,
    string? userAgent, Func<IReadOnlyList<SignalCensorshipRoutes.Route>> routes, SocketsHttpHandler directHandler,
    IReadOnlyList<bool> frontProtocols)
    : HttpMessageHandler
{
    private readonly HttpMessageInvoker direct = new(directHandler);
    private readonly SemaphoreSlim connectGate = new(1);
    private readonly Dictionary<(bool Http2, bool AllowHttp11), RoutePool> pools = [];
    private bool disposed;

    /// <inheritdoc/>
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Uri address = request.RequestUri ?? throw new InvalidOperationException("An absolute HTTPS request URI is required.");
        Version version = request.Version;
        HttpVersionPolicy policy = request.VersionPolicy;
        bool http2 = version == HttpVersion.Version20;
        bool allowHttp11 = http2 && policy == HttpVersionPolicy.RequestVersionOrLower;
        bool canUseFronts = http2 ? frontProtocols.Contains(true) || allowHttp11 && frontProtocols.Contains(false)
            : version == HttpVersion.Version11 && frontProtocols.Contains(false);
        if (!canUseFronts || address.Scheme != Uri.UriSchemeHttps ||
            !address.IdnHost.Equals(service.IdnHost, StringComparison.OrdinalIgnoreCase) || address.Port != service.Port)
            return await direct.SendAsync(request, cancellationToken).ConfigureAwait(false);

        RoutePool pool = await GetPoolAsync((http2, allowHttp11), cancellationToken).ConfigureAwait(false);
        if (pool.Front is not { } front)
            return await pool.Invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);

        string? host = request.Headers.Host;
        try
        {
            request.RequestUri = new Uri(address.GetLeftPart(UriPartial.Authority) + front.PathPrefix + address.PathAndQuery,
                new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
            request.Headers.Host = front.HttpHost;
            request.Version = front.Http2 ? HttpVersion.Version20 : HttpVersion.Version11;
            request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
            return await pool.Invoker.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            request.RequestUri = address;
            request.Headers.Host = host;
            request.Version = version;
            request.VersionPolicy = policy;
        }
    }

    private async Task<RoutePool> GetPoolAsync((bool Http2, bool AllowHttp11) protocols, CancellationToken cancellationToken)
    {
        await connectGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            lock (pools)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                if (pools.TryGetValue(protocols, out RoutePool? current) && !current.Failed)
                    return current;
            }

            using var timeout = new CancellationTokenSource(options.ConnectTimeout, options.TimeProvider);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
            var preface = new Http2ClientPreface();
            SignalSockets.HttpRoute winner;
            try
            {
                winner = await sockets.ConnectHttpRoutesAsync(service, userAgent, routes().Where(route =>
                    route.DomainFront is not { } front || front.Http2 == protocols.Http2 || protocols.AllowHttp11),
                    protocols.Http2, stop.Token, preface.WriteAsync).ConfigureAwait(false);
            }
            catch (OperationCanceledException error) when (!cancellationToken.IsCancellationRequested && timeout.IsCancellationRequested)
            {
                throw new HttpRequestException("The HTTPS connection timed out.", new TimeoutException(error.Message, error));
            }
            catch (Exception error) when (error is IOException or SocketException or AuthenticationException or TimeoutException)
            {
                throw new HttpRequestException("The HTTPS connection failed.", error);
            }

            var replacement = new RoutePool(sockets, service, userAgent, routes, protocols.Http2, winner, preface);
            lock (pools)
            {
                if (disposed)
                {
                    replacement.Dispose();
                    throw new ObjectDisposedException(nameof(SignalHttpServiceHandler));
                }
                if (pools.Remove(protocols, out RoutePool? previous))
                    previous.Dispose();
                pools.Add(protocols, replacement);
            }
            return replacement;
        }
        finally
        {
            connectGate.Release();
        }
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            lock (pools)
            {
                disposed = true;
                foreach (RoutePool pool in pools.Values)
                    pool.Dispose();
                pools.Clear();
            }
            direct.Dispose();
        }
        base.Dispose(disposing);
    }

    private sealed class RoutePool : IDisposable
    {
        private Stream? initial;
        private volatile bool failed;

        internal RoutePool(SignalSockets sockets, Uri service, string? userAgent,
            Func<IReadOnlyList<SignalCensorshipRoutes.Route>> routes, bool http2, SignalSockets.HttpRoute winner,
            Http2ClientPreface preface)
        {
            Front = winner.Route.DomainFront;
            initial = winner.Stream;
            SocketsHttpHandler handler = sockets.CreateHandler();
            preface.AttachTo(handler);
            handler.ConnectCallback = async (_, token) =>
            {
                if (Interlocked.Exchange(ref initial, null) is { } connected)
                    return connected;
                try
                {
                    // A pooled request already has its HTTP authority and path. New sockets must use the same HTTP route.
                    var replacement = await sockets.ConnectHttpRoutesAsync(service, userAgent, routes().Where(Matches),
                        http2, token, preface.WriteAsync).ConfigureAwait(false);
                    return replacement.Stream;
                }
                catch (Exception) when (!token.IsCancellationRequested)
                {
                    failed = true;
                    throw;
                }
            };
            Invoker = new HttpMessageInvoker(handler);
        }

        internal SignalCensorshipRoutes.Front? Front { get; }
        internal HttpMessageInvoker Invoker { get; }
        internal bool Failed => failed;

        private bool Matches(SignalCensorshipRoutes.Route route) => route.DomainFront?.Http2 == Front?.Http2 &&
            route.DomainFront?.HttpHost == Front?.HttpHost &&
            route.DomainFront?.PathPrefix == Front?.PathPrefix;

        /// <inheritdoc/>
        public void Dispose()
        {
            Invoker.Dispose();
            Interlocked.Exchange(ref initial, null)?.Dispose();
        }
    }
}
