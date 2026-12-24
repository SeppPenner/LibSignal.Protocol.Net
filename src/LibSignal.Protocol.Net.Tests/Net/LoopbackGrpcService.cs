// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of rust/net/chat/src/grpc.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private sealed class LoopbackGrpcService(WebApplication app, LocalSignalWebSocket tls) : IAsyncDisposable
    {
        private readonly ConcurrentQueue<Exception> errors = new();

        internal static Task<LoopbackGrpcService> StartAsync(params Reply[] replies) => StartAsync(null, replies);

        internal static async Task<LoopbackGrpcService> StartAsync(Func<HttpContext, Task>? acceptChat, params Reply[] replies)
        {
            var tls = new LocalSignalWebSocket();
            var builder = WebApplication.CreateSlimBuilder([]);
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = HttpProtocols.Http2;
                listen.UseHttps(tls.Certificate);
            }));
            var app = builder.Build();
            var server = new LoopbackGrpcService(app, tls);
            if (acceptChat is not null)
            {
                app.UseWebSockets();
                app.MapMethods("/v1/websocket/", ["CONNECT"], acceptChat);
            }
            foreach (var route in replies.GroupBy(reply => reply.Path))
            {
                var pending = new ConcurrentQueue<Reply>(route);
                app.MapPost(route.Key, context => server.ReplyAsync(context, pending));
            }

            try
            {
                await app.StartAsync(tls.Token);
                return server;
            }
            catch
            {
                await server.DisposeAsync();
                throw;
            }
        }

        internal SignalGrpcClient CreateClient(bool authenticated)
        {
            var address = new UriBuilder(app.Urls.Single()) { Host = "localhost" }.Uri;
            var options = new SignalNetworkOptions { Tls = tls.Trust, UseIpv6 = false, UseDnsOverHttps = false };
            var handler = new SignalSockets(options, [IPAddress.Loopback], address.IdnHost).CreateHttpServiceHandler(address);
            var headers = new Dictionary<string, string>();
            if (authenticated)
                headers.Add("authorization", "Basic dGVzdDp0ZXN0");
            return new SignalGrpcClient(address, new HttpMessageInvoker(handler), headers, options, ownsTransport: true);
        }

        internal Task<ChatConnection> ConnectChatAsync(ChatConnectionOptions chat, CancellationToken token)
        {
            var address = new UriBuilder(app.Urls.Single()) { Host = "localhost", Scheme = "wss", Path = "/v1/websocket/" }.Uri;
            var options = new SignalNetworkOptions { Tls = tls.Trust, UseIpv6 = false, UseDnsOverHttps = false };
            return ChatConnection.ConnectCoreAsync(address, chat, options, [IPAddress.Loopback], true, token);
        }

        private async Task ReplyAsync(HttpContext context, ConcurrentQueue<Reply> pending)
        {
            try
            {
                Assert.IsTrue(pending.TryDequeue(out Reply? reply), $"Unexpected request to {context.Request.Path}.");
                Assert.AreEqual("HTTP/2", context.Request.Protocol);
                Assert.AreEqual("application/grpc", context.Request.ContentType);
                Assert.AreEqual("trailers", context.Request.Headers.TE.ToString());
                using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://localhost" + context.Request.Path))
                {
                    Version = HttpVersion.Version20,
                    Content = new StreamContent(context.Request.Body)
                };
                if (context.Request.Headers.TryGetValue("Authorization", out var authorization))
                {
                    Assert.AreEqual("Basic dGVzdDp0ZXN0", authorization.ToString());
                    request.Headers.Add("Authorization", authorization.ToString());
                }

                using var handler = new HttpMessageInvoker(reply, disposeHandler: false);
                using var response = await handler.SendAsync(request, context.RequestAborted);
                context.Response.StatusCode = (int)response.StatusCode;
                context.Response.ContentType = response.Content.Headers.ContentType?.MediaType;
                foreach (var header in response.Headers)
                    context.Response.Headers[header.Key] = header.Value.ToArray();
                foreach (var trailer in response.TrailingHeaders)
                    context.Response.DeclareTrailer(trailer.Key);
                await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
                foreach (var trailer in response.TrailingHeaders)
                    context.Response.AppendTrailer(trailer.Key, trailer.Value.ToArray());
            }
            catch (Exception exception)
            {
                errors.Enqueue(exception);
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await app.DisposeAsync();
            tls.Dispose();
            if (errors.TryDequeue(out Exception? error))
                throw new AssertFailedException("The loopback gRPC request did not match its fixture.", error);
        }
    }
}
