// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws/connection.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class WebSocketUpgradeHandler(HttpMessageHandler inner, SignalWebSocketIdleOptions options,
    TimeProvider clock) : DelegatingHandler(inner)
{
    internal WebSocketIdleStream? UpgradedStream { get; private set; }

    /// <inheritdoc/>
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        HttpResponseMessage response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        bool isUpgrade = response.StatusCode == HttpStatusCode.SwitchingProtocols ||
            response.StatusCode == HttpStatusCode.OK && request.Headers.Protocol == "websocket";
        if (!isUpgrade || UpgradedStream is not null)
            return response;

        try
        {
            HttpContent content = response.Content;
            Stream transport = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            var stream = new WebSocketIdleStream(transport, options, clock);
            response.Content = new UpgradedContent(content, stream);
            UpgradedStream = stream;
            return response;
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }

    private sealed class UpgradedContent(HttpContent inner, Stream stream) : HttpContent
    {
        /// <inheritdoc/>
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult(stream);

        /// <inheritdoc/>
        protected override Task<Stream> CreateContentReadStreamAsync(CancellationToken cancellationToken) =>
            Task.FromResult(stream);

        /// <inheritdoc/>
        protected override Stream CreateContentReadStream(CancellationToken cancellationToken) => stream;

        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream target, TransportContext? context) =>
            stream.CopyToAsync(target);

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                stream.Dispose();
                inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
