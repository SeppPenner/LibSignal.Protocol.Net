// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/http_client.rs tests (libsignal v0.110.0).

#nullable enable

using System;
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
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises pinned HTTP/2 requests and cancellation over a loopback service.</summary>
[TestClass]
public sealed class SignalHttpTests
{
    /// <summary>Posts through a distinct HTTP authority and verifies request and response data over HTTP/2.</summary>
    [TestMethod]
    [DataRow("")]
    [DataRow("/prefix")]
    public async Task Http2RequestPath(string prefix)
    {
        using var tls = new LocalSignalWebSocket();
        await using var app = await StartServerAsync(tls, async context =>
        {
            Assert.AreEqual("HTTP/2", context.Request.Protocol);
            Assert.AreEqual("POST", context.Request.Method);
            Assert.AreEqual("different-from-sni.test-hostname", context.Request.Host.Value);
            Assert.AreEqual(prefix + "/request/path", context.Request.Path.Value);
            Assert.AreEqual("test-value", context.Request.Headers["test-header"].ToString());
            Assert.AreEqual(0L, context.Request.ContentLength);
            context.Response.Headers["test-response-header"] = "test-response-value";
            await context.Response.WriteAsync("response", tls.Token);
        });
        using HttpClient client = Client(app, tls, prefix);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/request/path") { Content = new ByteArrayContent([]) };
        request.Headers.Add("test-header", "test-value");
        request.Version = HttpVersion.Version20;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        using HttpResponseMessage response = await client.SendAsync(request, tls.Token);
        Assert.AreEqual(HttpVersion.Version20, response.Version);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual("test-response-value", response.Headers.GetValues("test-response-header").Single());
        Assert.AreEqual("response", await response.Content.ReadAsStringAsync(tls.Token));
    }

    /// <summary>Completes a second HTTP/2 stream while the first is pending, then cancels the pending stream.</summary>
    [TestMethod]
    public async Task CancelPendingHttp2Requests()
    {
        using var tls = new LocalSignalWebSocket();
        var pendingRequest = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var aborted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var app = await StartServerAsync(tls, async context =>
        {
            Assert.AreEqual("HTTP/2", context.Request.Protocol);
            if (context.Request.Path == "/ready")
            {
                await context.Response.WriteAsync("response", tls.Token);
                return;
            }
            Assert.AreEqual("/pending", context.Request.Path.Value);
            pendingRequest.SetResult();
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted);
            }
            catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
            {
                aborted.SetResult();
            }
        });
        using HttpClient client = Client(app, tls, "");
        Task<string> pending = client.GetStringAsync("/pending", tls.Token);
        await pendingRequest.Task.WaitAsync(tls.Token);
        Assert.AreEqual("response", await client.GetStringAsync("/ready", tls.Token));
        Assert.IsFalse(pending.IsCompleted);
        client.CancelPendingRequests();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await pending);
        await aborted.Task.WaitAsync(tls.Token);
        Assert.AreEqual("response", await client.GetStringAsync("/ready", tls.Token));
    }

    /// <summary>Rejects an invalid HTTP authority during request construction without calling the service.</summary>
    [TestMethod]
    public async Task InvalidHttpAuthority()
    {
        using var tls = new LocalSignalWebSocket();
        int requests = 0;
        await using var app = await StartServerAsync(tls, _ =>
        {
            Interlocked.Increment(ref requests);
            return Task.CompletedTask;
        });
        using HttpClient client = Client(app, tls, "", "invalid hostname &&?");
        await Assert.ThrowsExactlyAsync<FormatException>(() => client.GetAsync("/request/path", tls.Token));
        Assert.AreEqual(0, Volatile.Read(ref requests));
    }

    /// <summary>Merges default headers while preserving repeated values and explicit request headers.</summary>
    [TestMethod]
    [DataRow(0, new string[0])]
    [DataRow(1, new string[] { "a=a", "b=b1", "b=b2", "c=c" })]
    [DataRow(2, new string[] { "a=A1", "a=A2", "b=B1", "c=c1", "c=c2", "d=d" })]
    public async Task DefaultHeaderMerging(int variant, string[] expected)
    {
        using var tls = new LocalSignalWebSocket();
        await using var app = await StartServerAsync(tls, context =>
        {
            string[] actual = context.Request.Headers.Where(header => header.Key is "a" or "b" or "c" or "d")
                .SelectMany(header => context.Request.Headers.GetCommaSeparatedValues(header.Key)
                    .Select(value => $"{header.Key}={value}")).ToArray();
            CollectionAssert.AreEquivalent(expected, actual);
            return Task.CompletedTask;
        });
        using HttpClient client = Client(app, tls, "");
        using var request = new HttpRequestMessage(HttpMethod.Get, "/request/path")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        if (variant == 1)
        {
            client.DefaultRequestHeaders.Add("a", "a");
            client.DefaultRequestHeaders.Add("b", new[] { "b1", "b2" });
            client.DefaultRequestHeaders.Add("c", "c");
        }
        if (variant == 2)
        {
            request.Headers.Add("a", new[] { "A1", "A2" });
            request.Headers.Add("b", "B1");
            client.DefaultRequestHeaders.Add("a", "a");
            client.DefaultRequestHeaders.Add("c", new[] { "c1", "c2" });
            client.DefaultRequestHeaders.Add("d", "d");
        }
        using HttpResponseMessage response = await client.SendAsync(request, tls.Token);
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
    }

    internal static async Task<WebApplication> StartServerAsync(LocalSignalWebSocket tls, RequestDelegate respond, bool webSockets = false)
    {
        var builder = WebApplication.CreateSlimBuilder([]);
        builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = HttpProtocols.Http2;
            listen.UseHttps(tls.Certificate);
        }));
        var app = builder.Build();
        try
        {
            if (webSockets)
                app.UseWebSockets();
            app.Run(respond);
            await app.StartAsync(tls.Token);
            return app;
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
    }

    private static HttpClient Client(WebApplication app, LocalSignalWebSocket tls, string prefix,
        string host = "different-from-sni.test-hostname")
    {
        var address = new UriBuilder(app.Urls.Single()) { Host = "service.invalid" }.Uri;
        var front = new SignalCensorshipRoutes.Front("localhost", host, prefix, tls.Trust, address.Port, Http2: true);
        var options = new SignalNetworkOptions { Tls = tls.Trust, UseIpv6 = false, UseDnsOverHttps = false };
        return new HttpClient(new SignalSockets(options, [IPAddress.Loopback], address.IdnHost)
            .CreateHttpServiceHandler(address, configuredRoutes: [new(front)]))
        {
            BaseAddress = address,
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
    }
}
