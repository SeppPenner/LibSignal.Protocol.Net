// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route.rs, rust/net/infra/src/route/{resolve,schedule,connect/interface_monitor}.rs and
// rust/net/src/{connect_state,env}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the upstream route scheduling and fallback providers without network services.</summary>
[TestClass]
public sealed class SignalRouteTests
{
    /// <summary>Provides the cancellation token for asynchronous tests.</summary>
    public TestContext TestContext { get; set; } = null!;

    /// <summary>Reports a route failure when the only route's resolver returns no data.</summary>
    [TestMethod]
    public async Task RouteFailsWhenNameHasNoAddresses()
    {
        var clock = new FakeTimeProvider();
        var reply = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var requested = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = new SignalNetworkOptions
        {
            TimeProvider = clock,
            Resolver = new SignalDns(true, false, clock, (host, _) =>
            {
                requested.SetResult(host);
                return reply.Task;
            }),
        };
        Task<SignalSockets.HttpRoute> result = new SignalSockets(options, []).ConnectHttpRoutesAsync(
            new Uri("https://hostname/"), null, [new()], false, TestContext.CancellationToken);
        Assert.AreEqual("hostname", await requested.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.CancellationToken));
        Assert.IsFalse(result.IsCompleted);
        reply.SetResult([]);
        var error = await Assert.ThrowsExactlyAsync<IOException>(() => result);
        Assert.AreEqual("No route connected.", error.Message);
    }

    /// <summary>Resolves both hostnames of a local-resolution SOCKS route concurrently and emits all address pairs in order.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ResolvesLocalSocksRoute(bool proxyFirst)
    {
        var clock = new FakeTimeProvider();
        var proxyReply = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var targetReply = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = Channel.CreateUnbounded<string>();
        var options = new SignalNetworkOptions
        {
            TimeProvider = clock,
            Proxy = new Uri("socks5://proxy-domain:1080"),
            Resolver = new SignalDns(true, false, clock, (host, _) =>
            {
                Assert.IsTrue(started.Writer.TryWrite(host));
                return host == "proxy-domain" ? proxyReply.Task : targetReply.Task;
            }),
        };
        var route = new SignalCensorshipRoutes.Route();
        var service = new Uri("https://target-domain:443/");
        var connector = new SignalSockets(options, []);
        Task<SignalSockets.Peer[]> resolve = connector.ResolvePeersAsync(service, route, TestContext.CancellationToken);
        string[] names = new string[2];
        for (int i = 0; i < names.Length; i++)
            names[i] = await started.Reader.ReadAsync(TestContext.CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        CollectionAssert.AreEquivalent(new[] { "proxy-domain", "target-domain" }, names);
        var proxy4 = IPAddress.Parse("192.0.2.100");
        var proxy6 = IPAddress.Parse("3fff::ffff");
        var target4 = IPAddress.Parse("192.0.2.1");
        var secondTarget4 = IPAddress.Parse("192.0.2.2");
        var target6 = IPAddress.Parse("3fff::1234");
        if (proxyFirst)
            proxyReply.SetResult([proxy4, proxy6]);
        else
            targetReply.SetResult([target4, secondTarget4, target6]);
        Assert.IsFalse(resolve.IsCompleted);
        if (proxyFirst)
            targetReply.SetResult([target4, secondTarget4, target6]);
        else
            proxyReply.SetResult([proxy4, proxy6]);

        SignalSockets.Peer[] expected =
        [
            new(proxy6, target6, SignalDnsSource.SystemLookup),
            new(proxy4, target4, SignalDnsSource.SystemLookup),
            new(proxy4, secondTarget4, SignalDnsSource.SystemLookup),
            new(proxy6, target4, SignalDnsSource.SystemLookup),
            new(proxy6, secondTarget4, SignalDnsSource.SystemLookup),
            new(proxy4, target6, SignalDnsSource.SystemLookup),
        ];
        SignalSockets.Peer[] actual = await resolve.WaitAsync(TimeSpan.FromSeconds(5), TestContext.CancellationToken);
        CollectionAssert.AreEqual(expected, actual);
        foreach (var peer in actual)
            Assert.AreEqual(new RouteHistory.RouteKey("target-domain", 443, peer.Address.ToString(), "socks5", peer.ProxyTarget),
                connector.RouteKey(service, route, peer));
    }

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

    /// <summary>Bounds cooldown by age and failure count under both route policies.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void CooldownDelayBounds(bool longTerm)
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var key = new RouteHistory.RouteKey("example", 443, "192.0.2.1");
        var record = new RouteHistory.Outcome(key, TimeSpan.Zero, false, longTerm);
        TimeSpan cutoff = longTerm ? TimeSpan.FromHours(6) : TimeSpan.FromMinutes(5);
        var random = new Random(0x63ac);
        Assert.AreEqual(TimeSpan.Zero, history.Delay(key, history.Now));
        for (int failures = 1; failures <= 6; failures++)
        {
            history.Record([record]);
            Assert.AreEqual(TimeSpan.Zero, history.Delay(key, cutoff));
            for (int i = 0; i < 99; i++)
            {
                TimeSpan age = TimeSpan.FromTicks(random.NextInt64(1, cutoff.Ticks));
                TimeSpan actual = history.Delay(key, age);
                Assert.IsTrue(actual >= TimeSpan.Zero && actual <= TimeSpan.FromSeconds(30));
                if (failures < 5)
                    Assert.IsTrue(actual < TimeSpan.FromSeconds(30));
            }
            if (failures >= 5)
                Assert.AreEqual(TimeSpan.FromSeconds(30), history.Delay(key, history.Now));
        }
    }

    /// <summary>Preserves the most recent failure through a reset with an earlier cutoff.</summary>
    [TestMethod]
    public void CooldownResetCutoff()
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var key = new RouteHistory.RouteKey("example", 443, "192.0.2.1");
        TimeSpan attempt = TimeSpan.FromSeconds(10);
        for (int i = 0; i < 3; i++)
        {
            TimeSpan started = history.Now;
            clock.Advance(attempt);
            history.Record([new RouteHistory.Outcome(key, started, false)]);
        }
        TimeSpan before = history.Delay(key, history.Now);
        Assert.IsTrue(before > TimeSpan.Zero);
        history.Reset(attempt);
        Assert.AreEqual(before, history.Delay(key, history.Now));
        history.Reset(history.Now);
        Assert.AreEqual(TimeSpan.Zero, history.Delay(key, history.Now));
    }

    /// <summary>Checks decay, expiration and promotion of short- and long-lived penalties.</summary>
    [TestMethod]
    public void CooldownDecayAndPromotion()
    {
        var history = new RouteHistory(new FakeTimeProvider());
        var shortOnly = new RouteHistory.RouteKey("example", 443, "192.0.2.1");
        var shortThenLong = new RouteHistory.RouteKey("example", 443, "192.0.2.2");
        var longThenShort = new RouteHistory.RouteKey("example", 443, "192.0.2.3");
        var shortFailure = new RouteHistory.Outcome(shortOnly, TimeSpan.Zero, false);
        history.Record([shortFailure,
            shortFailure with { Key = shortThenLong }, shortFailure with { Key = shortThenLong, LongTerm = true },
            shortFailure with { Key = longThenShort, LongTerm = true }, shortFailure with { Key = longThenShort }]);
        TimeSpan previousShort = history.Delay(shortOnly, TimeSpan.Zero);
        TimeSpan previousLong = history.Delay(shortThenLong, TimeSpan.Zero);
        Assert.AreEqual(previousLong, history.Delay(longThenShort, TimeSpan.Zero));
        for (int i = 1; i <= 5; i++)
        {
            TimeSpan shortDelay = history.Delay(shortOnly, TimeSpan.FromMinutes(i));
            TimeSpan longDelay = history.Delay(shortThenLong, TimeSpan.FromMinutes(72 * i));
            Assert.IsTrue(shortDelay < previousShort);
            Assert.IsTrue(longDelay < previousLong);
            Assert.AreEqual(longDelay, history.Delay(longThenShort, TimeSpan.FromMinutes(72 * i)));
            previousShort = shortDelay;
            previousLong = longDelay;
        }
        Assert.AreEqual(TimeSpan.Zero, previousShort);
        Assert.AreEqual(TimeSpan.Zero, previousLong);
        Assert.IsTrue(history.Delay(shortThenLong, TimeSpan.FromMinutes(5)) > TimeSpan.Zero);
    }

    /// <summary>Clears stale route failures when wall time advances during a system suspension.</summary>
    [TestMethod]
    public void CooldownExpiresAcrossSystemSleep()
    {
        var clock = new WallClockOnly();
        var history = new RouteHistory(clock);
        var key = new RouteHistory.RouteKey("example", 443, "192.0.2.1");
        history.Record([new RouteHistory.Outcome(key, history.Now, false, LongTerm: true)]);
        TimeSpan initial = history.Delay(key, history.Now);
        Assert.IsTrue(initial > TimeSpan.Zero);
        clock.WallTime += TimeSpan.FromHours(3);
        history.RemoveExpired();
        Assert.AreEqual(initial, history.Delay(key, history.Now));
        clock.WallTime += TimeSpan.FromHours(3);
        history.RemoveExpired();
        Assert.AreEqual(TimeSpan.Zero, history.Delay(key, history.Now));
    }

    /// <summary>Starts the first address of each resolved group before the second address wave.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    public async Task ScheduleResolvedRouteGroups(int groups)
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var starts = new List<(IPAddress Address, TimeSpan At)>();
        IPAddress[] first = Enumerable.Range(1, groups).Select(i => IPAddress.Parse($"3fff::{i}")).ToArray();
        IPAddress[] second = Enumerable.Range(1, groups).Select(i => IPAddress.Parse($"192.0.2.{i}")).ToArray();
        var providers = Enumerable.Range(0, groups).Select<int, Func<CancellationToken, Task<RouteConnector.Candidate<Stream>[]>>>(i =>
            _ => Task.FromResult(RouteConnector.Interleave([second[i], first[i]], useIpv6: true)
                .Select(ip => new RouteConnector.Candidate<Stream>(new($"host{i}", 443, ip.ToString()), _ =>
                {
                    starts.Add((ip, history.Now));
                    return Task.FromException<Stream>(new IOException("Route failed."));
                })).ToArray())).ToArray();

        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<Stream> race = RouteConnector.RaceAsync(providers, clock, history, stop.Token);
        CollectionAssert.AreEqual(first.Select(ip => (ip, TimeSpan.Zero)).ToArray(), starts);
        clock.Advance(TimeSpan.FromMilliseconds(299));
        Assert.HasCount(groups, starts);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await Assert.ThrowsExactlyAsync<IOException>(async () => await race.WaitAsync(stop.Token));
        CollectionAssert.AreEqual(first.Select(ip => (ip, TimeSpan.Zero))
            .Concat(second.Select(ip => (ip, TimeSpan.FromMilliseconds(300)))).ToArray(), starts);
    }

    /// <summary>Starts no work without resolved routes and releases the first group when it arrives.</summary>
    [TestMethod]
    public async Task ScheduleWaitsForResolvedInput()
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var routes = new TaskCompletionSource<RouteConnector.Candidate<Stream>[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<Stream> race = RouteConnector.RaceAsync<Stream>([token => routes.Task.WaitAsync(token)], clock, history, stop.Token);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.IsFalse(race.IsCompleted);
        using var expected = new MemoryStream();
        routes.SetResult([new(new("host", 443, "192.0.2.1"), _ => Task.FromResult<Stream>(expected))]);
        Assert.AreSame(expected, await race.WaitAsync(stop.Token));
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

    /// <summary>Preserves the active debounce deadline and restarts it after an in-order group arrives.</summary>
    [TestMethod]
    public async Task RepeatedOutOfOrderResolution()
    {
        var clock = new ObservedClock(TimeSpan.FromSeconds(5));
        var history = new RouteHistory(clock);
        var providers = Enumerable.Range(0, 10).Select(_ => new TaskCompletionSource<RouteConnector.Candidate<Stream>[]>(
            TaskCreationOptions.RunContinuationsAsynchronously)).ToArray();
        var starts = Channel.CreateUnbounded<(int Group, TimeSpan Time)>();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var expected = new MemoryStream();
        Task<Stream> race = RouteConnector.RaceAsync<Stream>(providers.Select(provider =>
            new Func<CancellationToken, Task<RouteConnector.Candidate<Stream>[]>>(token => provider.Task.WaitAsync(token))).ToArray(),
            clock, history, stop.Token);

        Assert.IsFalse(race.IsCompleted);
        Assert.IsFalse(starts.Reader.TryRead(out _));
        Resolve(0);
        Resolve(5);
        await Started(0, 0);
        await DebounceRegistered();
        clock.Advance(TimeSpan.FromSeconds(5));
        await Started(5, 5);

        Resolve(1);
        await Started(1, 5);
        Resolve(3);
        Resolve(9);
        await DebounceRegistered();
        Task<Stream> observation = race.WaitAsync(TimeSpan.FromSeconds(2.5), clock, stop.Token);
        clock.Advance(TimeSpan.FromSeconds(2.5));
        await Assert.ThrowsExactlyAsync<TimeoutException>(() => observation);
        Assert.IsFalse(starts.Reader.TryRead(out _));
        clock.Advance(TimeSpan.FromSeconds(2.5));
        await Started(3, 10);

        await DebounceRegistered();
        clock.Advance(TimeSpan.FromSeconds(2.5));
        Resolve(2);
        await Started(2, 12.5);
        await DebounceRegistered();
        clock.Advance(TimeSpan.FromSeconds(4.999));
        Assert.IsFalse(starts.Reader.TryRead(out _));
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await Started(9, 17.5);

        Resolve(4);
        Resolve(6);
        await Started(4, 17.5);
        await Started(6, 17.5);
        Resolve(8);
        await DebounceRegistered();
        Resolve(7);
        await Started(7, 17.5);
        await Started(8, 17.5);
        Assert.AreSame(expected, await race.WaitAsync(stop.Token));
        Assert.IsFalse(starts.Reader.TryRead(out _));

        void Resolve(int group) => providers[group].SetResult([new(new("host", 443, $"192.0.2.{group + 1}"), _ =>
        {
            Assert.IsTrue(starts.Writer.TryWrite((group, history.Now)));
            return group == 8 ? Task.FromResult<Stream>(expected) : Task.FromException<Stream>(new IOException("Try the next route."));
        })]);

        async Task Started(int group, double seconds) =>
            Assert.AreEqual((group, TimeSpan.FromSeconds(seconds)), await starts.Reader.ReadAsync(stop.Token));

        async Task DebounceRegistered()
        {
            long now = clock.GetTimestamp();
            long registered;
            do
                registered = await clock.TimerRegistrations.Reader.ReadAsync(stop.Token);
            while (registered < now);
            Assert.AreEqual(now, registered);
        }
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

    /// <summary>Allows completed transport results before detection and during the interface-change grace period.</summary>
    [TestMethod]
    [DataRow(false, true, 1000)]
    [DataRow(false, false, 1000)]
    [DataRow(false, true, 5000)]
    [DataRow(false, false, 5000)]
    [DataRow(false, true, 12500)]
    [DataRow(false, false, 12500)]
    [DataRow(true, true, 1000)]
    [DataRow(true, false, 1000)]
    [DataRow(true, true, 5000)]
    [DataRow(true, false, 5000)]
    [DataRow(true, true, 12500)]
    [DataRow(true, false, 12500)]
    public async Task InterfaceMonitorPreservesCompletedResult(bool networkEvent, bool succeeds, int delayMilliseconds)
    {
        var clock = new ObservedClock(TimeSpan.FromSeconds(5));
        var history = new RouteHistory(clock);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var monitor = new RouteInterfaceMonitor(clock, history,
            _ => history.Now < TimeSpan.FromSeconds(10) ? IPAddress.Loopback : IPAddress.IPv6Loopback,
            networkEvent ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(5));
        var failure = new IOException("Transport failure");
        Task<Stream> connecting = monitor.ConnectAsync<Stream>(IPAddress.Loopback, async token =>
        {
            await Task.Delay(TimeSpan.FromMilliseconds(delayMilliseconds), clock, token);
            return succeeds ? new MemoryStream() : throw failure;
        }, stop.Token);

        if (delayMilliseconds > 10000)
        {
            clock.Advance(TimeSpan.FromSeconds(10));
            if (networkEvent)
                history.Reset();
            await clock.TimerRegistered.WaitAsync(stop.Token);
            clock.Advance(TimeSpan.FromMilliseconds(delayMilliseconds - 10000));
        }
        else
            clock.Advance(TimeSpan.FromMilliseconds(delayMilliseconds));

        if (succeeds)
        {
            using Stream connection = await connecting.WaitAsync(stop.Token);
        }
        else
            Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<IOException>(() => connecting.WaitAsync(stop.Token)));
        Assert.AreEqual(TimeSpan.FromMilliseconds(delayMilliseconds), history.Now);
    }

    /// <summary>Classifies proxy failures according to the successes across the whole attempt.</summary>
    [TestMethod]
    [DataRow("ddpp", "----")]
    [DataRow("Ddpp", "--LL")]
    [DataRow("ppdD", "LL--")]
    [DataRow("pPdd", "----")]
    [DataRow("pPdD", "----")]
    [DataRow("dDpP", "----")]
    public void ClassifiesDirectAndProxiedOutcomes(string outcomes, string expected)
    {
        var entries = outcomes.Select((entry, index) => new RouteHistory.Outcome(
            new RouteHistory.RouteKey("example", 443 + index, "192.0.2.1", entry is 'P' or 'p' ? "socks5" : null),
            TimeSpan.Zero, char.IsUpper(entry))).ToList();
        CollectionAssert.AreEqual(expected.Select(value => value == 'L').ToArray(),
            RouteConnector.ClassifyOutcomes(entries).Select(entry => entry.LongTerm).ToArray());
    }

    /// <summary>Discards partial outcomes when an overall connection deadline interrupts the race.</summary>
    [TestMethod]
    public async Task OverallTimeoutDoesNotApplyPartialOutcomes()
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var first = new RouteHistory.RouteKey("example", 443, "192.0.2.1");
        var second = new RouteHistory.RouteKey("example", 443, "192.0.2.2");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(1), clock);
        Task<Stream> race = RouteConnector.RaceAsync<Stream>([_ => Task.FromResult<RouteConnector.Candidate<Stream>[]>(
        [
            new(first, _ => Task.FromException<Stream>(new IOException())),
            new(second, async token =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
                throw new InvalidOperationException();
            }),
        ])], clock, history, deadline.Token);
        clock.Advance(TimeSpan.FromSeconds(1));
        await Assert.ThrowsExactlyAsync<OperationCanceledException>(async () => await race.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.AreEqual(TimeSpan.Zero, history.Delay(first, history.Now));
        Assert.AreEqual(TimeSpan.Zero, history.Delay(second, history.Now));
    }

    /// <summary>Applies two service penalties for a fatal server rejection and preserves them across interface resets.</summary>
    [TestMethod]
    public async Task ServiceCooldownSurvivesInterfaceReset()
    {
        var clock = new FakeTimeProvider();
        var routes = new RouteHistory(clock);
        var services = new RouteHistory(clock);
        var service = new RouteHistory.RouteKey("example", 443, "");
        var route = service with { Address = "192.0.2.1" };
        await Assert.ThrowsExactlyAsync<IOException>(() => RouteConnector.RaceAsync<Stream>(
            [_ => Task.FromResult<RouteConnector.Candidate<Stream>[]>([new(route, _ => Task.FromException<Stream>(new IOException()))])],
            clock, routes, default, _ => true, service, services, _ => true));
        TimeSpan cooldown = services.Delay(service, services.Now);
        Assert.AreEqual(30 * (Math.Pow(10, .4) - 1) / 9, cooldown.TotalSeconds, .00001);
        Assert.AreEqual(TimeSpan.Zero, routes.Delay(route, routes.Now));
        routes.Reset();
        Assert.AreEqual(cooldown, services.Delay(service, services.Now));

        Task<Stream> race = RouteConnector.RaceAsync<Stream>(
            [_ => Task.FromResult<RouteConnector.Candidate<Stream>[]>([new(route, _ => Task.FromResult<Stream>(new MemoryStream()))])],
            clock, routes, default, service: service, serviceHistory: services);
        clock.Advance(cooldown - TimeSpan.FromMilliseconds(1));
        Assert.IsFalse(race.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        using Stream connection = await race.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.AreEqual(TimeSpan.Zero, services.Delay(service, services.Now));
    }

    /// <summary>Keeps trying routes after an untrusted certificate and surfaces it if the race exhausts its routes.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task UntrustedCertificateAsFallback(int finalResult)
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var untrusted = new SignalUntrustedCertificateException(new System.Security.Authentication.AuthenticationException());
        var fatal = new IOException("Client aborted");
        Task<Stream> race = RouteConnector.RaceAsync<Stream>(
        [
            Route(1, () => Task.FromException<Stream>(new IOException("Connection refused"))),
            Route(2, () => Task.FromException<Stream>(new WebSocketException("TLS failed", untrusted))),
            Route(3, () => finalResult switch
            {
                0 => Task.FromException<Stream>(new TimeoutException()),
                1 => Task.FromResult<Stream>(new MemoryStream()),
                _ => Task.FromException<Stream>(fatal),
            }),
        ], clock, history, default, error => ReferenceEquals(error, fatal), diagnoseUntrustedCertificate: true);
        if (finalResult == 1)
        {
            using Stream connection = await race;
        }
        else if (finalResult == 2)
            Assert.AreSame(fatal, await Assert.ThrowsExactlyAsync<IOException>(() => race));
        else
            Assert.AreSame(untrusted, await Assert.ThrowsExactlyAsync<SignalUntrustedCertificateException>(() => race));

        static Func<CancellationToken, Task<RouteConnector.Candidate<Stream>[]>> Route(int port, Func<Task<Stream>> connect) =>
            _ => Task.FromResult<RouteConnector.Candidate<Stream>[]>(
                [new(new RouteHistory.RouteKey("example", port, "192.0.2.1"), _ => connect())]);
    }

    /// <summary>Continues after a failed WebSocket upgrade and connects on the next route.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task WebSocketUpgradeFallsBack(bool closes)
    {
        using var rejected = new LocalSignalWebSocket();
        using var accepted = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions { TimeProvider = clock, UseIpv6 = false, UseDnsOverHttps = false };
        var first = new SignalCensorshipRoutes.Front("localhost", "first.example", "/first", rejected.Trust, rejected.Uri.Port);
        var second = new SignalCensorshipRoutes.Front("localhost", "second.example", "/second", accepted.Trust,
            accepted.Uri.Port, Name: "proxyf");
        Task failure = rejected.RunAsync(async (stream, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /first/v1/websocket/ HTTP/1.1\r\n");
            if (!closes)
                await stream.WriteAsync("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), token);
        });
        Task success = accepted.RunAsync(async (stream, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /second/v1/websocket/ HTTP/1.1\r\n");
            using var socket = await LocalSignalWebSocket.UpgradeAsync(stream, request, "", token);
            await socket.SendAsync(new byte[] { 1 }.AsMemory(), WebSocketMessageType.Binary, true, token);
        });
        await using var winner = await SignalWebSocket.ConnectAsync(new Uri("wss://service.invalid/v1/websocket/"),
            new SignalSockets(options, []), options, new Dictionary<string, string>(), accepted.Token,
            configuredRoutes: [new(first), new(second)]);
        CollectionAssert.AreEqual(new byte[] { 1 }, (await winner.ReceiveAsync(accepted.Token)).Payload.ToArray());
        Assert.AreEqual("proxyf", winner.ConnectionInfo!.Route);
        Assert.AreEqual(TimeSpan.Zero, options.Routes.Now);
        await Task.WhenAll(failure, success);
    }

    /// <summary>Continues on the next front after an HTTP/2 preface fails on an established TLS connection.</summary>
    [TestMethod]
    public async Task Http2HandshakeFallsBack()
    {
        using var rejected = new LocalSignalWebSocket();
        using var accepted = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions { TimeProvider = clock, UseIpv6 = false, UseDnsOverHttps = false };
        var first = new SignalCensorshipRoutes.Front("localhost", "first.example", "/first", rejected.Trust,
            rejected.Uri.Port, Http2: true);
        var second = new SignalCensorshipRoutes.Front("localhost", "second.example", "/second", accepted.Trust,
            accepted.Uri.Port, Http2: true, Name: "proxyf");
        Task failure = rejected.RunTlsAsync(async (ssl, token) =>
        {
            Assert.AreEqual(SslApplicationProtocol.Http2, ssl.NegotiatedApplicationProtocol);
            try
            {
                Assert.AreEqual(0, await ssl.ReadAsync(new byte[1], token));
            }
            catch (IOException error) when (error.InnerException is SocketException { SocketErrorCode: SocketError.ConnectionReset })
            {
                // Disposing the rejected TLS transport can reset the socket without sending application data.
            }
        }, alpn: SslApplicationProtocol.Http2);
        Task success = accepted.RunTlsAsync(async (ssl, token) =>
        {
            byte[] greeting = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray();
            byte[] received = new byte[greeting.Length];
            await ssl.ReadExactlyAsync(received, token);
            CollectionAssert.AreEqual(greeting, received);
        }, alpn: SslApplicationProtocol.Http2);
        var preface = new Http2ClientPreface();
        var sockets = new SignalSockets(options, []);
        var attempts = new List<string>();
        await using var winner = await sockets.ConnectHttpRoutesAsync(new Uri("https://service.invalid/"),
            null, [new(first), new(second)], true, accepted.Token, (tls, token) =>
            {
                string thumbprint = tls.RemoteCertificate!.GetCertHashString();
                attempts.Add(thumbprint);
                return thumbprint == rejected.Certificate.Thumbprint
                    ? ValueTask.FromException(new IOException("The HTTP/2 preface could not be sent."))
                    : preface.WriteAsync(tls, token);
            });
        Assert.AreEqual(second, winner.Route.DomainFront);
        var peer = new SignalSockets.Peer(IPAddress.Loopback);
        Assert.AreEqual("proxyf", sockets.Describe(winner.Route, peer).Route);
        CollectionAssert.AreEqual(new[] { rejected.Certificate.Thumbprint, accepted.Certificate.Thumbprint }, attempts);
        Assert.AreEqual(TimeSpan.Zero, options.Routes.Now);
        await Task.WhenAll(failure, success);
    }

    /// <summary>Times out a WebSocket upgrade at the configured virtual deadline.</summary>
    [TestMethod]
    public async Task WebSocketUpgradeDeadline()
    {
        using var local = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions
        {
            TimeProvider = clock, ConnectTimeout = TimeSpan.FromSeconds(31), Tls = local.Trust,
            UseIpv6 = false, UseDnsOverHttps = false,
        };
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task server = local.RunAsync((_, _, _) =>
        {
            received.SetResult();
            return release.Task;
        });
        Task<SignalWebSocket> connection = SignalWebSocket.ConnectAsync(local.Uri, new SignalSockets(options, []),
            options, new Dictionary<string, string>(), local.Token);
        try
        {
            await received.Task.WaitAsync(local.Token);
            clock.Advance(TimeSpan.FromMilliseconds(30999));
            Assert.IsFalse(connection.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
            await Assert.ThrowsExactlyAsync<TimeoutException>(() => connection.WaitAsync(local.Token));
            Assert.AreEqual(options.ConnectTimeout, options.Routes.Now);
        }
        finally
        {
            release.TrySetResult();
            await server;
        }
    }

    /// <summary>Records service cooldowns only for the corresponding confirmed upgrade rejections.</summary>
    [TestMethod]
    [DataRow(508, true)]
    [DataRow(429, true)]
    [DataRow(400, false)]
    [DataRow(401, false)]
    [DataRow(403, false)]
    public async Task ConfirmedUpgradeRejectionRecordsServiceCooldown(int status, bool backsOff)
    {
        using var local = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions { TimeProvider = clock, UseIpv6 = false, UseDnsOverHttps = false };
        var front = new SignalCensorshipRoutes.Front("localhost", "front.example", "/service", local.Trust, local.Uri.Port);
        var service = new Uri("wss://service.invalid/v1/websocket/");
        var key = new RouteHistory.RouteKey(service.IdnHost, service.Port, "");
        Task server = local.RunAsync(async (stream, _, token) =>
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status} Rejected\r\nx-signal-timestamp:\r\nContent-Length: 0\r\n\r\n"), token));
        Assert.AreEqual(TimeSpan.Zero, options.Services.Delay(key, options.Services.Now));
        var error = await Assert.ThrowsExactlyAsync<SignalUpgradeException>(() => SignalWebSocket.ConnectAsync(service,
            new SignalSockets(options, []), options, new Dictionary<string, string>(), local.Token, useHttp2: true,
            configuredRoutes: [new(front)]));
        Assert.AreEqual(status, (int)error.StatusCode);
        Assert.IsTrue(error.IsServerRejection);
        Assert.AreEqual(backsOff, options.Services.Delay(key, options.Services.Now) > TimeSpan.Zero);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.AreEqual(TimeSpan.Zero, options.Services.Delay(key, options.Services.Now));
        await server;
    }

    /// <summary>Stops a shared WebSocket, HTTP/2 or preconnection route race on a local interface abort.</summary>
    [TestMethod]
    public async Task ClientAbortStopsSharedRace()
    {
        var clock = new FakeTimeProvider();
        var routes = new RouteHistory(clock);
        var services = new RouteHistory(clock);
        var service = new RouteHistory.RouteKey("example", 443, "");
        var abort = new RouteInterfaceChangedException();
        int alternativeAttempts = 0;
        Task<Stream> race = RouteConnector.RaceAsync<Stream>([_ => Task.FromResult<RouteConnector.Candidate<Stream>[]>(
        [
            new(service with { Address = "192.0.2.1" }, _ => Task.FromException<Stream>(abort)),
            new(service with { Address = "192.0.2.2" }, _ =>
            {
                alternativeAttempts++;
                return Task.FromResult<Stream>(new MemoryStream());
            }),
        ])], clock, routes, default, service: service, serviceHistory: services);
        Assert.AreSame(abort, await Assert.ThrowsExactlyAsync<RouteInterfaceChangedException>(() => race));
        Assert.AreEqual(0, alternativeAttempts);
        Assert.AreEqual(TimeSpan.Zero, routes.Delay(service with { Address = "192.0.2.1" }, routes.Now));
        Assert.AreEqual(TimeSpan.Zero, services.Delay(service, services.Now));
    }

    /// <summary>Reschedules queued addresses and keeps their spacing after a network change during the race.</summary>
    [TestMethod]
    public async Task NetworkChangeReschedulesQueuedRoutes()
    {
        var spacing = TimeSpan.FromMilliseconds(300);
        var clock = new ObservedClock(spacing);
        var history = new RouteHistory(clock);
        var first = new RouteHistory.RouteKey("example", 443, "192.0.2.1");
        var second = first with { Address = "192.0.2.2" };
        history.Record([new(first, history.Now, false), new(second, history.Now, false)]);
        TimeSpan[] starts = new TimeSpan[2];
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<Stream> race = RouteConnector.RaceAsync<Stream>([_ => Task.FromResult<RouteConnector.Candidate<Stream>[]>(
        [
            new(first, _ =>
            {
                starts[0] = history.Now;
                return Task.FromException<Stream>(new IOException());
            }),
            new(second, _ =>
            {
                starts[1] = history.Now;
                return Task.FromResult<Stream>(new MemoryStream());
            }),
        ])], clock, history, stop.Token);
        var resetAt = TimeSpan.FromMilliseconds(500);
        clock.Advance(resetAt);
        Assert.IsFalse(race.IsCompleted);
        history.Reset();
        await clock.TimerRegistered.WaitAsync(stop.Token);
        clock.Advance(spacing);
        using Stream winner = await race.WaitAsync(stop.Token);
        CollectionAssert.AreEqual(new[] { resetAt, resetAt + spacing }, starts);
    }

    /// <summary>Uses the greater of service and route cooldowns before adding address spacing.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task ServiceAndRouteCooldowns(int routeFailures)
    {
        var service = new RouteHistory.RouteKey("example", 443, "");
        var first = service with { Address = "192.0.2.2" };
        var second = service with { Address = "192.0.2.1" };
        var setupClock = new FakeTimeProvider();
        var setupHistory = new RouteHistory(setupClock);
        setupHistory.Record(Enumerable.Repeat(new RouteHistory.Outcome(second, TimeSpan.Zero, false), routeFailures).ToArray());
        setupHistory.Record([new(service, TimeSpan.Zero, false)]);
        TimeSpan serviceDelay = setupHistory.Delay(service, TimeSpan.Zero);
        TimeSpan routeDelay = setupHistory.Delay(second, TimeSpan.Zero);
        TimeSpan spacing = TimeSpan.FromMilliseconds(300);
        TimeSpan secondStart = (routeDelay > serviceDelay ? routeDelay : serviceDelay) + spacing;
        // Task.Delay registers its timer at whole-millisecond resolution.
        var clock = new ObservedClock(TimeSpan.FromMilliseconds(Math.Floor((secondStart - serviceDelay).TotalMilliseconds)));
        var history = new RouteHistory(clock);
        var services = new RouteHistory(clock);
        history.Record(Enumerable.Repeat(new RouteHistory.Outcome(second, TimeSpan.Zero, false), routeFailures).ToArray());
        services.Record([new(service, TimeSpan.Zero, false)]);
        TimeSpan[] starts = new TimeSpan[2];
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task<Stream> race = RouteConnector.RaceAsync<Stream>([_ => Task.FromResult<RouteConnector.Candidate<Stream>[]>(
        [new(first, _ => Fail(0)), new(second, _ => Fail(1))])], clock, history, stop.Token,
            service: service, serviceHistory: services);
        clock.Advance(serviceDelay);
        await clock.TimerRegistered.WaitAsync(stop.Token);
        clock.Advance(secondStart - serviceDelay);
        await Assert.ThrowsExactlyAsync<IOException>(() => race.WaitAsync(stop.Token));
        CollectionAssert.AreEqual(new[] { serviceDelay, secondStart }, starts);

        Task<Stream> Fail(int index)
        {
            starts[index] = history.Now;
            return Task.FromException<Stream>(new IOException("Connection refused."));
        }
    }

    /// <summary>Retains failed route outcomes from preconnection and prioritizes the previously successful route.</summary>
    [TestMethod]
    public async Task PreconnectionRecordsOutcomes()
    {
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        var bad = new RouteHistory.RouteKey("example", 443, "192.0.2.1", TlsName: "fail");
        var good = bad with { TlsName = "fake-sni" };
        int failures = 0;
        int successes = 0;
        Func<CancellationToken, Task<RouteConnector.Candidate<Stream>[]>>[] providers =
        [
            _ => Task.FromResult<RouteConnector.Candidate<Stream>[]>([new(bad, _ =>
            {
                failures++;
                return Task.FromException<Stream>(new IOException("Connection refused."));
            })]),
            _ => Task.FromResult<RouteConnector.Candidate<Stream>[]>([new(good, _ =>
            {
                successes++;
                return Task.FromResult<Stream>(new MemoryStream());
            })]),
        ];
        using Stream preconnected = await RouteConnector.RaceAsync(providers, clock, history, default, preconnecting: true);
        Assert.AreEqual(1, failures);
        Assert.AreEqual(1, successes);
        Assert.IsTrue(history.Delay(bad, history.Now) > TimeSpan.Zero);
        using Stream connected = await RouteConnector.RaceAsync(providers, clock, history, default);
        Assert.AreEqual(1, failures);
        Assert.AreEqual(2, successes);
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

    /// <summary>Applies the winning HTTPS route's authority and path for both new and pooled requests.</summary>
    [TestMethod]
    [DataRow(false, false, false, false)]
    [DataRow(true, false, false, false)]
    [DataRow(true, false, false, true)]
    [DataRow(false, true, false, false)]
    [DataRow(true, true, false, false)]
    [DataRow(false, false, true, false)]
    [DataRow(true, false, true, false)]
    public async Task HttpsRoutePathAndAuthority(bool fronted, bool explicitProxy, bool reflector, bool preferHttp2)
    {
        using var service = new LocalSignalWebSocket();
        using var outer = new LocalSignalWebSocket();
        using var tcpProxy = new TcpListener(IPAddress.Loopback, 0);
        Uri? proxy = null;
        if (explicitProxy)
        {
            tcpProxy.Start();
            proxy = new Uri($"http://127.0.0.1:{((IPEndPoint)tcpProxy.LocalEndpoint).Port}");
        }
        var options = new SignalNetworkOptions { Tls = service.Trust, Proxy = proxy, UseDnsOverHttps = false, UseIpv6 = false };
        var front = new SignalCensorshipRoutes.Front("localhost", "front.example", "/service", service.Trust, service.Uri.Port);
        var tunnel = new SignalCensorshipRoutes.Front("localhost", "tunnel.example", "/tls-tunnel", outer.Trust, outer.Uri.Port);
        Uri address = new UriBuilder("https", fronted ? "service.invalid" : "localhost", service.Uri.Port).Uri;
        SignalCensorshipRoutes.Route route = new(fronted ? front : null, reflector ? tunnel : null);
        SignalCensorshipRoutes.Route[] routes = fronted && !explicitProxy && !reflector ? [new(), route] : [route];
        string prefix = fronted ? front.PathPrefix : "";
        string authority = fronted ? front.HttpHost : address.Authority;
        Task server = service.RunTlsAsync(async (stream, token) =>
        {
            for (int i = 0; i < 2; i++)
            {
                string request = await LocalSignalWebSocket.ReadHeaderAsync(stream, token);
                StringAssert.StartsWith(request, $"GET {prefix}/v1/a%2Fb?key=%2B&index={i} HTTP/1.1\r\n");
                StringAssert.Contains(request, $"Host: {authority}\r\n");
                await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray(), token);
            }
        });
        Task relay = explicitProxy ? RunExplicitProxyAsync() : reflector ? outer.RunAsync(RunReflectorAsync) : Task.CompletedTask;
        using (var client = new HttpClient(new SignalSockets(options, []).CreateHttpServiceHandler(address,
            "test-client", routes)))
        {
            for (int i = 0; i < 2; i++)
            {
                var target = new Uri(address, $"/v1/a%2Fb?key=%2B&index={i}");
                using var request = new HttpRequestMessage(HttpMethod.Get, target);
                if (preferHttp2)
                {
                    request.Version = HttpVersion.Version20;
                    request.VersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
                }
                using var response = await client.SendAsync(request, service.Token);
                Assert.AreEqual("ok", await response.Content.ReadAsStringAsync(service.Token));
                Assert.AreEqual(target, request.RequestUri);
                Assert.IsNull(request.Headers.Host);
            }
            await Task.WhenAll(server, relay);
        }

        async Task RunExplicitProxyAsync()
        {
            using TcpClient incoming = await tcpProxy.AcceptTcpClientAsync(service.Token);
            using var target = new TcpClient();
            Stream stream = incoming.GetStream();
            string request = await LocalSignalWebSocket.ReadHeaderAsync(stream, service.Token);
            StringAssert.StartsWith(request, $"CONNECT localhost:{service.Uri.Port} HTTP/1.1\r\n");
            await target.ConnectAsync(IPAddress.Loopback, service.Uri.Port, service.Token);
            await stream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), service.Token);
            Stream destination = target.GetStream();
            await RelayAsync(token => stream.CopyToAsync(destination, token), token => destination.CopyToAsync(stream, token), service.Token);
        }

        async Task RunReflectorAsync(SslStream stream, string request, CancellationToken token)
        {
            StringAssert.StartsWith(request, "GET /tls-tunnel HTTP/1.1\r\n");
            StringAssert.Contains(request, "Host: tunnel.example\r\n");
            StringAssert.Contains(request, $"x-signal-host: localhost:{service.Uri.Port}\r\n");
            using var socket = await LocalSignalWebSocket.UpgradeAsync(stream, request, "", token);
            using var target = new TcpClient();
            await target.ConnectAsync(IPAddress.Loopback, service.Uri.Port, token);
            Stream destination = target.GetStream();
            await RelayAsync(stop => UploadAsync(socket, destination, stop), stop => DownloadAsync(socket, destination, stop), token);
        }
    }

    private static async Task RelayAsync(Func<CancellationToken, Task> upload, Func<CancellationToken, Task> download,
        CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task up = upload(stop.Token);
        Task down = download(stop.Token);
        await Task.WhenAny(up, down);
        await stop.CancelAsync();
        try
        {
            await Task.WhenAll(up, down);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Closing one direction ends the relay.
        }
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
        internal Channel<long> TimerRegistrations { get; } = Channel.CreateUnbounded<long>();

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
            {
                registered.TrySetResult();
                TimerRegistrations.Writer.TryWrite(clock.GetTimestamp());
            }
            return timer;
        }
    }

    private sealed class WallClockOnly : TimeProvider
    {
        internal DateTimeOffset WallTime { get; set; } = DateTimeOffset.UnixEpoch;

        /// <inheritdoc/>
        public override DateTimeOffset GetUtcNow() => WallTime;

        /// <inheritdoc/>
        public override long GetTimestamp() => 0;
    }
}
