// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route.rs, rust/net/infra/src/route/{schedule,connect/interface_monitor}.rs and
// rust/net/src/{connect_state,env}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the upstream route scheduling and fallback providers without network services.</summary>
[TestClass]
public sealed class SignalRouteTests
{
    /// <summary>Starts the next connection after 500 ms with one attempt pending and after 1000 ms with two.</summary>
    [TestMethod]
    public async Task ConnectionStartsStaggerWithPendingCount()
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var second = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var third = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var starts = new TimeSpan[3];
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var candidates = Enumerable.Range(0, 3).Select(i => new RouteConnector.Candidate<Stream>(
            new RouteHistory.RouteKey("example", 443, i.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            async token =>
            {
                starts[i] = history.Now;
                if (i == 2)
                {
                    third.TrySetResult();
                    return new MemoryStream();
                }
                if (i == 1)
                    second.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                throw new InvalidOperationException();
            })).ToArray();
        Task<Stream> race = RouteConnector.RaceAsync<Stream>([_ => Task.FromResult(candidates)], clock, history, stop.Token);
        clock.Advance(TimeSpan.FromMilliseconds(499));
        Assert.IsFalse(second.Task.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await second.Task.WaitAsync(stop.Token);
        clock.Advance(TimeSpan.FromMilliseconds(999));
        Assert.IsFalse(third.Task.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        using Stream winner = await race;
        CollectionAssert.AreEqual(new[] { TimeSpan.Zero, TimeSpan.FromMilliseconds(500), TimeSpan.FromMilliseconds(1500) }, starts);
    }

    /// <summary>Expires route penalties and clears a route's failures on success or network change.</summary>
    [TestMethod]
    public void CooldownRemembersAndClearsOutcomes()
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var route = new RouteHistory.RouteKey("example", 443, "192.0.2.1");
        var other = new RouteHistory.RouteKey("example", 443, "2001:db8::1");
        for (int i = 1; i <= 5; i++)
        {
            history.Record([new RouteHistory.Outcome(route, history.Now, false)]);
            var expected = TimeSpan.FromSeconds(30 * (Math.Pow(10, i / 5d) - 1) / 9);
            Assert.AreEqual(expected.TotalMilliseconds, history.Delay(route, history.Now).TotalMilliseconds, 0.01);
        }
        Assert.AreEqual(TimeSpan.Zero, history.Delay(other, history.Now));
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.AreEqual(TimeSpan.Zero, history.Delay(route, history.Now));
        history.Record([new RouteHistory.Outcome(route, history.Now, false, LongTerm: true)]);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.IsTrue(history.Delay(route, history.Now) > TimeSpan.Zero);
        history.Record([new RouteHistory.Outcome(route, history.Now, true)]);
        Assert.AreEqual(TimeSpan.Zero, history.Delay(route, history.Now));
        history.Record([new RouteHistory.Outcome(other, history.Now, false)]);
        history.Reset();
        Assert.AreEqual(TimeSpan.Zero, history.Delay(other, history.Now));
    }

    /// <summary>Debounces a resolved lower-priority group for five seconds while earlier DNS is outstanding.</summary>
    [TestMethod]
    public async Task OutOfOrderResolutionDebounce()
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var preferred = new TaskCompletionSource<RouteConnector.Candidate<Stream>[]>();
        var other = new RouteConnector.Candidate<Stream>(new RouteHistory.RouteKey("second.example", 443, "192.0.2.2"),
            _ => Task.FromResult<Stream>(new MemoryStream()));
        Task<Stream> connection = RouteConnector.RaceAsync<Stream>(
            [token => preferred.Task.WaitAsync(token), _ => Task.FromResult(new[] { other })], clock, history, stop.Token);
        clock.Advance(TimeSpan.FromMilliseconds(4999));
        Assert.IsFalse(connection.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        using Stream winner = await connection.WaitAsync(stop.Token);
    }

    /// <summary>Gives the pending connection one second to finish after detecting an interface change.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task InterfaceChangeAbortsConnection(bool networkEvent)
    {
        var clock = new ObservedClock(TimeSpan.FromSeconds(1));
        var history = new RouteHistory(clock);
        var previous = IPAddress.Parse("192.0.2.1");
        var replacement = IPAddress.Parse("192.0.2.2");
        IPAddress current = previous;
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var monitor = new RouteInterfaceMonitor(clock, history, _ => Volatile.Read(ref current));
        Task<Stream> connecting = monitor.ConnectAsync<Stream>(IPAddress.Loopback, async token =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new InvalidOperationException();
        }, stop.Token);
        Volatile.Write(ref current, replacement);
        if (networkEvent)
            history.Reset();
        else
            clock.Advance(TimeSpan.FromSeconds(5));
        await clock.TimerRegistered.WaitAsync(stop.Token);
        clock.Advance(TimeSpan.FromMilliseconds(999));
        Assert.IsFalse(connecting.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await Assert.ThrowsExactlyAsync<RouteInterfaceChangedException>(async () => await connecting.WaitAsync(stop.Token));
    }

    /// <summary>Checks the production and staging fronting paths, provider selection, and user proxy precedence.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void EnvironmentRoutes(bool staging)
    {
        SignalEnvironment environment = staging ? SignalEnvironment.Staging : SignalEnvironment.Production;
        string suffix = staging ? "-staging" : "";
        var options = new SignalNetworkOptions
        {
            DomainFronting = SignalDomainFronting.OneDomainPerProxy,
            EnableCensorshipCircumvention = true,
        };
        foreach (var (endpoint, prefix) in new[]
        {
            (environment.Chat, "/service"), (environment.Cdsi, "/cdsi"), (environment.Svr2, "/svr2"),
            (environment.Svrb, "/svrb"), (environment.BackupTransfer, "/bts"),
        })
        {
            var routes = SignalCensorshipRoutes.ForService(endpoint.Address, options, () => 4);
            Assert.HasCount(9, routes);
            Assert.IsNull(routes[0].DomainFront);
            Assert.AreEqual("pinterest.com", routes[1].DomainFront!.TlsName);
            Assert.AreEqual($"reflector{suffix}-signal.global.ssl.fastly.net", routes[1].DomainFront!.HttpHost);
            Assert.AreEqual(prefix + suffix, routes[1].DomainFront!.PathPrefix);
            Assert.AreEqual("googlemail.com", routes[2].DomainFront!.TlsName);
            Assert.AreSame(SignalTlsPolicy.GoogleReflectorRoots, routes[2].DomainFront!.Trust);
            Assert.AreEqual("/tls-tunnel" + suffix, routes[3].Reflector!.PathPrefix);
            Assert.AreEqual(routes[1].DomainFront!.TlsName, routes[4].Host(endpoint.Address));
            Assert.AreEqual("googlemail.com", routes[6].Reflector!.TlsName);
        }

        var explicitProxy = new SignalNetworkOptions
        {
            DomainFronting = SignalDomainFronting.AllDomains, EnableCensorshipCircumvention = true,
            Proxy = new Uri("socks5://localhost"),
        };
        var explicitRoutes = SignalCensorshipRoutes.ForService(environment.Chat.Address, explicitProxy, () => 4);
        Assert.HasCount(9, explicitRoutes);
        Assert.IsTrue(explicitRoutes.All(route => route.Reflector is null));
    }

    /// <summary>Uses the TLS name for validation while sending the configured fronting path and HTTP Host.</summary>
    [TestMethod]
    public async Task DomainFrontedUpgrade()
    {
        using var local = new LocalSignalWebSocket();
        var options = new SignalNetworkOptions { UseDnsOverHttps = false };
        var front = new SignalCensorshipRoutes.Front("localhost", "front.example", "/service", local.Trust, local.Uri.Port);
        Task server = local.RunAsync(async (stream, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /service/v1/websocket/?q=1 HTTP/1.1");
            StringAssert.Contains(request, "Host: front.example");
            using var socket = await LocalSignalWebSocket.UpgradeAsync(stream, request, "", token);
            await socket.SendAsync(new byte[] { 1, 2, 3 }.AsMemory(), WebSocketMessageType.Binary, true, token);
        });
        var service = new Uri("wss://service.example/v1/websocket/?q=1");
        await using var connected = await SignalWebSocket.ConnectAsync(service, new SignalSockets(options, []), options,
            new Dictionary<string, string>(), local.Token, configuredRoutes: [new(front)]);
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, (await connected.ReceiveAsync(local.Token)).Payload.ToArray());
        await server;
    }

    /// <summary>Relays a complete inner TLS and WebSocket upgrade over a CDN reflector WebSocket.</summary>
    [TestMethod]
    public async Task ReflectorTunnel()
    {
        using var service = new LocalSignalWebSocket();
        using var reflector = new LocalSignalWebSocket();
        var options = new SignalNetworkOptions { Tls = service.Trust, UseDnsOverHttps = false };
        var front = new SignalCensorshipRoutes.Front("localhost", "front.example", "/tls-tunnel", reflector.Trust,
            reflector.Uri.Port);
        Task server = service.RunAsync(async (stream, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /v1/websocket/ HTTP/1.1");
            using var socket = await LocalSignalWebSocket.UpgradeAsync(stream, request, "", token);
            await socket.SendAsync(new byte[] { 4, 5, 6 }.AsMemory(), WebSocketMessageType.Binary, true, token);
        });
        Task proxy = reflector.RunAsync(async (stream, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /tls-tunnel HTTP/1.1");
            StringAssert.Contains(request, "Host: front.example");
            StringAssert.Contains(request, $"x-signal-host: localhost:{service.Uri.Port}");
            StringAssert.Contains(request, "User-Agent: test-client libsignal/0.110.0");
            using var ws = await LocalSignalWebSocket.UpgradeAsync(stream, request, "", token);
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, service.Uri.Port, token);
            using var relay = CancellationTokenSource.CreateLinkedTokenSource(token);
            var target = client.GetStream();
            Task upload = UploadAsync(ws, target, relay.Token);
            Task download = DownloadAsync(ws, target, relay.Token);
            await Task.WhenAny(upload, download);
            await relay.CancelAsync();
            try
            {
                await Task.WhenAll(upload, download);
            }
            catch (Exception error) when (error is OperationCanceledException or WebSocketException)
            {
                // Closing either side ends the relay.
            }
        });
        var headers = new Dictionary<string, string> { ["user-agent"] = "test-client libsignal/0.110.0" };
        await using (var connected = await SignalWebSocket.ConnectAsync(service.Uri, new SignalSockets(options, []), options,
            headers, service.Token, configuredRoutes: [new(Reflector: front)]))
        {
            CollectionAssert.AreEqual(new byte[] { 4, 5, 6 }, (await connected.ReceiveAsync(service.Token)).Payload.ToArray());
        }
        await Task.WhenAll(server, proxy);
    }

    private static async Task UploadAsync(WebSocket socket, Stream target, CancellationToken token)
    {
        byte[] buffer = new byte[16384];
        while (true)
        {
            ValueWebSocketReceiveResult result = await socket.ReceiveAsync(buffer.AsMemory(), token);
            if (result.MessageType == WebSocketMessageType.Close)
                return;
            Assert.AreEqual(WebSocketMessageType.Binary, result.MessageType);
            await target.WriteAsync(buffer.AsMemory(0, result.Count), token);
        }
    }

    private static async Task DownloadAsync(WebSocket socket, Stream target, CancellationToken token)
    {
        byte[] buffer = new byte[16384];
        int read;
        while ((read = await target.ReadAsync(buffer, token)) != 0)
            await socket.SendAsync(buffer.AsMemory(0, read), WebSocketMessageType.Binary, true, token);
    }

    private sealed class ObservedClock(TimeSpan observedDelay) : TimeProvider
    {
        private readonly FakeTimeProvider clock = new();
        private readonly TaskCompletionSource registered = new(TaskCreationOptions.RunContinuationsAsynchronously);

        internal Task TimerRegistered => registered.Task;

        internal void Advance(TimeSpan amount) => clock.Advance(amount);

        /// <inheritdoc/>
        public override DateTimeOffset GetUtcNow() => clock.GetUtcNow();

        /// <inheritdoc/>
        public override long GetTimestamp() => clock.GetTimestamp();

        /// <inheritdoc/>
        public override long TimestampFrequency => clock.TimestampFrequency;

        /// <inheritdoc/>
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            ITimer timer = clock.CreateTimer(callback, state, dueTime, period);
            if (dueTime == observedDelay)
                registered.TrySetResult();
            return timer;
        }
    }
}
