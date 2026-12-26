// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/tests/chat_connect_timing.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Routes = LibSignal.Net.SignalCensorshipRoutes;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the original three-route chat connection schedules using virtual deadlines and localhost TLS.</summary>
[TestClass]
public sealed class ChatConnectTimingReferenceTests
{
    /// <summary>Checks the original no-DNS-delay and slow-DNS 15-second TCP deadline schedules.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalAllChatRoutesTimeOut(bool slowDns)
    {
        using var fixture = new TimingFixture(slowDns);
        fixture.Dial = (_, _, token) => new ValueTask(Task.Delay(Timeout.InfiniteTimeSpan, token));
        var pending = fixture.ConnectAsync();
        if (slowDns)
            fixture.Clock.Advance(TimeSpan.FromSeconds(3));
        var first = await fixture.NextDialAsync();
        fixture.Clock.Advance(TimeSpan.FromMilliseconds(500));
        var second = await fixture.NextDialAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(1));
        var third = await fixture.NextDialAsync();
        TimeSpan start = TimeSpan.FromSeconds(slowDns ? 3 : 0);
        CollectionAssert.AreEqual(new[] { start, start + TimeSpan.FromMilliseconds(500), start + TimeSpan.FromMilliseconds(1500) },
            new[] { first.When, second.When, third.When });
        CollectionAssert.AreEqual(fixture.Endpoints.Select(peer => peer.Uri.Port).ToArray(),
            new[] { first.Port, second.Port, third.Port });
        fixture.Clock.Advance(TimeSpan.FromMilliseconds(14999));
        Assert.IsFalse(pending.IsCompleted);
        fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
        var error = await Assert.ThrowsExactlyAsync<WebSocketException>(() => pending.WaitAsync(fixture.Token));
        Assert.IsNotNull(error.InnerException);
        Assert.AreEqual(start + TimeSpan.FromMilliseconds(16500), fixture.Now);
    }

    /// <summary>Reaches the first front at 500 ms when the direct path hangs, fails after 30 seconds or is retried.</summary>
    [TestMethod]
    [DataRow("hang")]
    [DataRow("late refusal")]
    [DataRow("twice")]
    public async Task OriginalChatFrontReachability(string scenario)
    {
        using var fixture = new TimingFixture();
        fixture.Dial = async (socket, endpoint, token) =>
        {
            if (endpoint.Port != fixture.Endpoints[0].Uri.Port)
            {
                await socket.ConnectAsync(endpoint, token);
                return;
            }
            await Task.Delay(scenario == "late refusal" ? TimeSpan.FromSeconds(30) : Timeout.InfiniteTimeSpan, fixture.Clock, token);
            throw new SocketException((int)SocketError.ConnectionRefused);
        };
        int repetitions = scenario == "twice" ? 2 : 1;
        for (int i = 0; i < repetitions; i++)
        {
            var proxy = fixture.Endpoints[1].RunAsync(async (ssl, request, token) =>
            {
                Assert.StartsWith("GET /proxyf/v1/websocket/ HTTP/1.1", request);
                using var server = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            });
            TimeSpan start = fixture.Now;
            var pending = fixture.ConnectAsync();
            Assert.AreEqual(new DialEvent(fixture.Endpoints[0].Uri.Port, start), await fixture.NextDialAsync());
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(500));
            Assert.AreEqual(new DialEvent(fixture.Endpoints[1].Uri.Port, start + TimeSpan.FromMilliseconds(500)),
                await fixture.NextDialAsync());
            await using var winner = await pending.WaitAsync(fixture.Token);
            Assert.AreEqual("proxyf", winner.ConnectionInfo!.Route);
            Assert.AreEqual(TimeSpan.FromMilliseconds(500), fixture.Now - start);
            await proxy;
        }
    }

    /// <summary>Allows only the direct WebSocket upgrade request while all TCP and TLS routes are reachable.</summary>
    [TestMethod]
    public async Task OriginalChatUpgradeSilence()
    {
        using var fixture = new TimingFixture();
        var directRequest = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource[] tlsReady = fixture.Endpoints
            .Select(_ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).ToArray();
        var servers = fixture.Endpoints.Select((peer, index) => peer.RunWithSocketAsync(async (ssl, _, token) =>
        {
            tlsReady[index].TrySetResult();
            if (index == 0)
            {
                string request = await LocalSignalWebSocket.ReadHeaderAsync(ssl, token);
                Assert.StartsWith("GET /v1/websocket/ HTTP/1.1", request);
                directRequest.TrySetResult();
            }
            await finish.Task.WaitAsync(token);
            if (index != 0)
            {
                var scratch = new byte[1];
                try
                {
                    Assert.AreEqual(0, await ssl.ReadAsync(scratch, token));
                }
                catch (IOException error) when (error.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset })
                {
                    // Closing a cancelled TLS attempt can send a TCP reset instead of close_notify.
                }
            }
        })).ToArray();
        var pending = fixture.ConnectAsync();
        try
        {
            Assert.AreEqual(fixture.Endpoints[0].Uri.Port, (await fixture.NextDialAsync()).Port);
            await directRequest.Task.WaitAsync(fixture.Token);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(500));
            Assert.AreEqual(fixture.Endpoints[1].Uri.Port, (await fixture.NextDialAsync()).Port);
            await tlsReady[1].Task.WaitAsync(fixture.Token);
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.AreEqual(fixture.Endpoints[2].Uri.Port, (await fixture.NextDialAsync()).Port);
            await tlsReady[2].Task.WaitAsync(fixture.Token);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(58499));
            Assert.IsFalse(pending.IsCompleted);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
            await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending.WaitAsync(fixture.Token));
            Assert.AreEqual(TimeSpan.FromSeconds(60), fixture.Now);
        }
        finally
        {
            finish.TrySetResult();
        }
        await Task.WhenAll(servers);
    }

    /// <summary>Stops a pending TLS connection at the original 31-second overall connection deadline.</summary>
    [TestMethod]
    public async Task OriginalConnectStateDeadline()
    {
        using var fixture = new TimingFixture(connectTimeout: TimeSpan.FromSeconds(31));
        var clientHello = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Dial = async (socket, endpoint, token) =>
        {
            if (endpoint.Port != fixture.Endpoints[0].Uri.Port)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                return;
            }
            await Task.Delay(TimeSpan.FromSeconds(7), fixture.Clock, token);
            await socket.ConnectAsync(endpoint, token);
        };
        Task server = fixture.Endpoints[0].RunTcpAsync(async (peer, token) =>
        {
            Assert.AreEqual(1, await peer.Client.ReceiveAsync(new byte[1].AsMemory(), SocketFlags.Peek, token));
            clientHello.TrySetResult();
            await release.Task.WaitAsync(token);
        });
        var pending = fixture.ConnectAsync();
        try
        {
            Assert.AreEqual(fixture.Endpoints[0].Uri.Port, (await fixture.NextDialAsync()).Port);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(500));
            Assert.AreEqual(fixture.Endpoints[1].Uri.Port, (await fixture.NextDialAsync()).Port);
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.AreEqual(fixture.Endpoints[2].Uri.Port, (await fixture.NextDialAsync()).Port);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(5500));
            await clientHello.Task.WaitAsync(fixture.Token);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(23999));
            Assert.IsFalse(pending.IsCompleted);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
            await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending.WaitAsync(fixture.Token));
            Assert.AreEqual(TimeSpan.FromSeconds(31), fixture.Now);
        }
        finally
        {
            release.TrySetResult();
            await server;
        }
    }

    /// <summary>Races TCP while running only the first TLS handshake and moves to a front when the direct TLS deadline expires.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalChatSerialTls(bool directHangs)
    {
        using var fixture = new TimingFixture();
        var allowDirect = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sawHello = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<Socket>[] accepted = fixture.Endpoints
            .Select(_ => new TaskCompletionSource<Socket>(TaskCreationOptions.RunContinuationsAsynchronously)).ToArray();
        Task[] servers = fixture.Endpoints.Select((peer, index) => ServeAsync(peer, index)).ToArray();
        var pending = fixture.ConnectAsync();
        try
        {
            Assert.AreEqual(new DialEvent(fixture.Endpoints[0].Uri.Port, TimeSpan.Zero), await fixture.NextDialAsync());
            await sawHello.Task.WaitAsync(fixture.Token);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(500));
            Assert.AreEqual(new DialEvent(fixture.Endpoints[1].Uri.Port, TimeSpan.FromMilliseconds(500)), await fixture.NextDialAsync());
            var frontOne = await accepted[1].Task.WaitAsync(fixture.Token);
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.AreEqual(new DialEvent(fixture.Endpoints[2].Uri.Port, TimeSpan.FromMilliseconds(1500)), await fixture.NextDialAsync());
            var frontTwo = await accepted[2].Task.WaitAsync(fixture.Token);
            fixture.Clock.Advance(TimeSpan.FromMilliseconds(1499));
            Assert.AreEqual(0, frontOne.Available);
            Assert.AreEqual(0, frontTwo.Available);
            Assert.IsFalse(pending.IsCompleted);
            if (directHangs)
                fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
            else
                allowDirect.TrySetResult();
            await using var winner = await pending.WaitAsync(fixture.Token);
            Assert.AreEqual(!directHangs, winner.IsDirect);
            if (directHangs)
                Assert.AreEqual("proxyf", winner.ConnectionInfo!.Route);
            Assert.AreEqual(TimeSpan.FromMilliseconds(directHangs ? 3000 : 2999), fixture.Now);
        }
        finally
        {
            allowDirect.TrySetResult();
        }
        await Task.WhenAll(servers);

        async Task ServeAsync(LocalSignalWebSocket peer, int index)
        {
            try
            {
                await peer.RunWithSocketAsync(async (ssl, _, token) =>
                {
                    string request = await LocalSignalWebSocket.ReadHeaderAsync(ssl, token);
                    using var server = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
                }, beforeHandshake: async (tcp, token) =>
                {
                    accepted[index].TrySetResult(tcp);
                    if (index == 0)
                    {
                        Assert.AreEqual(1, await tcp.ReceiveAsync(new byte[1].AsMemory(), SocketFlags.Peek, token));
                        sawHello.TrySetResult();
                        await allowDirect.Task.WaitAsync(token);
                    }
                });
            }
            catch (Exception error) when ((index != 0 || directHangs) && error is IOException or SocketException
                or System.Security.Authentication.AuthenticationException)
            {
                // A failed or superseded route releases the local transport.
            }
        }
    }

    /// <summary>Uses the original seven-second DNS deadline or observes an earlier failure at three seconds.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalChatDnsFailure(bool early)
    {
        using var fixture = new TimingFixture(dnsFailure: early ? 3 : 7);
        var pending = fixture.ConnectAsync();
        fixture.Clock.Advance(TimeSpan.FromSeconds(early ? 3 : 7) - TimeSpan.FromMilliseconds(1));
        Assert.IsFalse(pending.IsCompleted);
        fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
        await Assert.ThrowsExactlyAsync<IOException>(() => pending.WaitAsync(fixture.Token));
        Assert.IsFalse(fixture.HasDial);
        Assert.AreEqual(TimeSpan.FromSeconds(early ? 3 : 7), fixture.Now);
    }

    /// <summary>Starts the winning direct route exactly when the original slow DNS lookup completes.</summary>
    [TestMethod]
    public async Task OriginalChatSlowDnsSuccess()
    {
        using var fixture = new TimingFixture(slowDns: true);
        Task server = fixture.Endpoints[0].RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
        });
        var pending = fixture.ConnectAsync();
        fixture.Clock.Advance(TimeSpan.FromMilliseconds(2999));
        Assert.IsFalse(fixture.HasDial);
        fixture.Clock.Advance(TimeSpan.FromMilliseconds(1));
        Assert.AreEqual(new DialEvent(fixture.Endpoints[0].Uri.Port, TimeSpan.FromSeconds(3)), await fixture.NextDialAsync());
        await using var client = await pending.WaitAsync(fixture.Token);
        Assert.IsTrue(client.IsDirect);
        Assert.IsFalse(fixture.HasDial);
        Assert.AreEqual(TimeSpan.FromSeconds(3), fixture.Now);
        await server;
    }

    private readonly record struct DialEvent(int Port, TimeSpan When);

    private sealed class TimingFixture : IDisposable
    {
        private readonly Channel<DialEvent> dials = Channel.CreateUnbounded<DialEvent>();
        private readonly CancellationTokenSource deadline = new(TimeSpan.FromSeconds(12));
        private readonly SignalNetworkOptions options;
        private readonly Uri service;
        private readonly Routes.Route[] routes;

        internal TimingFixture(bool slowDns = false, int? dnsFailure = null, TimeSpan? connectTimeout = null)
        {
            service = new Uri($"wss://staging.invalid:{Endpoints[0].Uri.Port}/v1/websocket/");
            routes =
            [
                new(Direct: new("direct.invalid", "localhost", Endpoints[0].Uri.Port, Endpoints[0].Trust, false, "direct.example")),
                new(new Routes.Front("localhost", "front1.example", "/proxyf", Endpoints[1].Trust, Endpoints[1].Uri.Port, Name: "proxyf")),
                new(new Routes.Front("localhost", "front2.example", "/proxyg", Endpoints[2].Trust, Endpoints[2].Uri.Port, Name: "proxyg")),
            ];
            options = new SignalNetworkOptions
            {
                TimeProvider = Clock,
                ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(60),
                UseIpv6 = false,
                UseDnsOverHttps = false,
                ConnectSocketAsync = ConnectSocketAsync,
                Resolver = new SignalDns(false, false, Clock, async (_, token) =>
                {
                    if (dnsFailure is { } seconds)
                    {
                        await Task.Delay(seconds == 3 ? TimeSpan.FromSeconds(seconds) : Timeout.InfiniteTimeSpan, Clock, token);
                        throw new SocketException((int)SocketError.HostNotFound);
                    }
                    if (slowDns)
                        await Task.Delay(TimeSpan.FromSeconds(3), Clock, token);
                    return [IPAddress.Loopback];
                }, systemTimeout: TimeSpan.FromSeconds(7)),
            };
        }

        internal FakeTimeProvider Clock { get; } = new(DateTimeOffset.UnixEpoch);
        internal LocalSignalWebSocket[] Endpoints { get; } = [new(), new(), new()];
        internal CancellationToken Token => deadline.Token;
        internal bool HasDial => dials.Reader.TryPeek(out _);
        internal TimeSpan Now => Clock.GetUtcNow() - DateTimeOffset.UnixEpoch;
        internal Func<Socket, IPEndPoint, CancellationToken, ValueTask>? Dial { get; set; }

        internal Task<SignalWebSocket> ConnectAsync() => SignalWebSocket.ConnectAsync(service, new SignalSockets(options, []),
            options, new Dictionary<string, string>(), Token, configuredRoutes: routes);
        internal ValueTask<DialEvent> NextDialAsync() => dials.Reader.ReadAsync(Token);

        private ValueTask ConnectSocketAsync(Socket socket, IPEndPoint endpoint, CancellationToken token)
        {
            Assert.AreEqual(IPAddress.Loopback, endpoint.Address);
            var started = new DialEvent(endpoint.Port, Now);
            ValueTask pending = Dial is { } connect ? connect(socket, endpoint, token) : socket.ConnectAsync(endpoint, token);
            Assert.IsTrue(dials.Writer.TryWrite(started));
            return pending;
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            deadline.Dispose();
            foreach (var endpoint in Endpoints)
                endpoint.Dispose();
        }
    }
}
