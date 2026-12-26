// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/dns.rs and rust/net/infra/src/dns/{custom_resolver,dns_message}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the upstream DNS lookup sequence and cache with a virtual clock.</summary>
[TestClass]
public sealed class SignalDnsTests
{
    /// <summary>Matches the DNS wire query and accepts a single DNS root marker.</summary>
    [TestMethod]
    public void QueryNameEncoding()
    {
        byte[] expected = Convert.FromHexString("0000010000010000000000000463686174067369676e616c036f72670000010001");
        CollectionAssert.AreEqual(expected, SignalDns.BuildQuery("chat.signal.org", 1));
        CollectionAssert.AreEqual(expected, SignalDns.BuildQuery("chat.signal.org.", 1));
    }

    /// <summary>Checks the maximum name and label lengths.</summary>
    [TestMethod]
    public void QueryNameLengthLimits()
    {
        string longestName = string.Join('.', Enumerable.Repeat("a", 127));
        Assert.HasCount(271, SignalDns.BuildQuery(longestName, 1));
        Assert.ThrowsExactly<ArgumentException>(() => SignalDns.BuildQuery(longestName + "a", 1));
        string longestLabel = new string('a', 63) + ".signal.org";
        Assert.IsNotEmpty(SignalDns.BuildQuery(longestLabel, 1));
        Assert.ThrowsExactly<ArgumentException>(() => SignalDns.BuildQuery("a" + longestLabel, 1));
    }

    /// <summary>Rejects empty labels at every position.</summary>
    [TestMethod]
    [DataRow("")]
    [DataRow(".")]
    [DataRow("chat..signal.org")]
    [DataRow(".chat.signal.org")]
    [DataRow("chat.signal.org..")]
    public void EmptyQueryLabel(string name) =>
        Assert.ThrowsExactly<ArgumentException>(() => SignalDns.BuildQuery(name, 1));

    /// <summary>Checks the managed outcomes for DNS errors, no answers and unrecognized records.</summary>
    [TestMethod]
    public void ReadsOnlyMatchingAddressRecords()
    {
        byte[] query = SignalDns.BuildQuery("chat.signal.org", 1);
        Assert.IsEmpty(SignalDns.ReadResponse(query, [], 1));
        byte[] response = (byte[])query.Clone();
        response[2] = 0x81;
        response[3] = 0x82;
        Assert.IsEmpty(SignalDns.ReadResponse(query, response, 1));
        response[3] = 0x80;
        Assert.IsEmpty(SignalDns.ReadResponse(query, response, 1));
        response[7] = 3;
        byte[] records =
        [
            .. response,
            0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 90, 0, 2, 0xc0, 0x0c,
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 90, 0, 3, 192, 0, 2,
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1,
        ];
        var parsed = SignalDns.ReadAnswer(query, records, 1);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, parsed.Addresses);
        Assert.AreEqual(60u, parsed.TtlSeconds);
    }

    private const string Host = "custom.example";
    private static readonly IPAddress V4 = IPAddress.Parse("192.0.2.1");
    private static readonly IPAddress V6 = IPAddress.Parse("2001:db8::1");
    private static readonly IPAddress Static = IPAddress.Parse("192.0.2.2");

    /// <summary>Keeps the original order within families and tries IPv6 first when available.</summary>
    [TestMethod]
    [DataRow(3, 3, "3fff::1,192.0.2.1,3fff::2,192.0.2.2,3fff::3,192.0.2.3")]
    [DataRow(1, 3, "3fff::1,192.0.2.1,3fff::2,3fff::3")]
    [DataRow(3, 1, "3fff::1,192.0.2.1,192.0.2.2,192.0.2.3")]
    [DataRow(3, 0, "192.0.2.1,192.0.2.2,192.0.2.3")]
    public void InterleaveAddressFamilies(int ipv4Count, int ipv6Count, string expected)
    {
        var addresses = Enumerable.Range(1, ipv4Count).Select(n => IPAddress.Parse($"192.0.2.{n}"))
            .Concat(Enumerable.Range(1, ipv6Count).Select(n => IPAddress.Parse($"3fff::{n}")));
        CollectionAssert.AreEqual(expected.Split(',').Select(IPAddress.Parse).ToArray(),
            RouteConnector.Interleave(addresses, useIpv6: true).ToArray());
    }

    /// <summary>Returns the configured answer family or the caller's fallback when no DNS answer is available.</summary>
    [TestMethod]
    [DataRow(true, "IPv4", false, "192.0.2.1")]
    [DataRow(true, "IPv6", false, "2001:db8::1")]
    [DataRow(true, "dual", false, "2001:db8::1,192.0.2.1")]
    [DataRow(true, "missing", false, "")]
    [DataRow(true, "timeout", false, "")]
    [DataRow(true, "missing", true, "2001:db8::1,192.0.2.2")]
    [DataRow(true, "timeout", true, "2001:db8::1,192.0.2.2")]
    [DataRow(false, "IPv4", false, "192.0.2.1")]
    [DataRow(false, "IPv6", false, "")]
    [DataRow(false, "dual", false, "192.0.2.1")]
    [DataRow(false, "missing", true, "192.0.2.2")]
    public async Task ResolveAddressFamilies(bool ipv6Enabled, string scenario, bool hasFallback, string expected)
    {
        var clock = new FakeTimeProvider();
        var resolver = new SignalDns(ipv6Enabled, false, clock, async (_, cancellationToken) =>
        {
            if (scenario == "timeout")
                await Task.Delay(TimeSpan.FromSeconds(6), clock, cancellationToken);
            return scenario switch
            {
                "IPv4" => [V4],
                "IPv6" or "timeout" => [V6],
                "dual" => [V4, V6],
                _ => throw new SocketException((int)SocketError.HostNotFound),
            };
        });
        Task<IPAddress[]> lookup = resolver.ResolveAsync(Host, hasFallback ? [Static, V6] : [], default);
        if (scenario == "timeout")
        {
            clock.Advance(TimeSpan.FromMilliseconds(4999));
            Assert.IsFalse(lookup.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
        }
        IPAddress[] expectedAddresses = expected.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(IPAddress.Parse).ToArray();
        CollectionAssert.AreEqual(expectedAddresses, await lookup.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    /// <summary>Tries system, HTTPS and static answers in order and stops at the first successful source.</summary>
    [TestMethod]
    [DataRow("answer", "answer", true, "192.0.2.1", 0)]
    [DataRow("timeout", "answer", true, "192.0.2.3", 1)]
    [DataRow("timeout", "timeout", true, "192.0.2.2", 1)]
    [DataRow("missing", "answer", true, "192.0.2.3", 1)]
    [DataRow("missing", "missing", true, "192.0.2.2", 1)]
    [DataRow("missing", "missing", false, "", 1)]
    [DataRow("missing", "timeout", false, "", 1)]
    public async Task ResolverSequence(string system, string doh, bool fallback, string expected, int expectedDohCalls)
    {
        var clock = new FakeTimeProvider();
        var dohStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int dohCalls = 0;
        var resolver = new SignalDns(false, true, clock, async (_, token) =>
        {
            if (system == "timeout")
                await Task.Delay(TimeSpan.FromSeconds(20), clock, token);
            return system == "answer" ? [V4] : [];
        }, async (_, type, token) =>
        {
            Assert.AreEqual((ushort)1, type);
            dohCalls++;
            dohStarted.SetResult();
            if (doh == "timeout")
                await Task.Delay(TimeSpan.FromSeconds(20), clock, token);
            return new SignalDns.DohAnswer(doh == "answer" ? [IPAddress.Parse("192.0.2.3")] : [], 1);
        });

        Task<SignalDns.LookupResult> lookup = resolver.ResolveWithSourceAsync(Host, fallback ? [Static] : [], default);
        if (system == "timeout")
        {
            clock.Advance(TimeSpan.FromMilliseconds(4999));
            Assert.IsFalse(dohStarted.Task.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
        }
        if (expectedDohCalls != 0)
            await dohStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        if (doh == "timeout")
        {
            clock.Advance(TimeSpan.FromMilliseconds(9999));
            Assert.IsFalse(lookup.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
        }
        var result = await lookup.WaitAsync(TimeSpan.FromSeconds(5));
        CollectionAssert.AreEqual(expected.Length == 0 ? [] : new[] { IPAddress.Parse(expected) }, result.Addresses);
        Assert.AreEqual(system == "answer" ? SignalDnsSource.SystemLookup
            : doh == "answer" ? SignalDnsSource.DnsOverHttpsLookup : SignalDnsSource.Static, result.Source);
        Assert.AreEqual(expectedDohCalls, dohCalls);
        clock.Advance(TimeSpan.FromSeconds(30));
    }

    /// <summary>Applies the current IPv6 flag to each new HTTPS DNS request.</summary>
    [TestMethod]
    public async Task DnsIpv6FlagSelectsQueryFamilies()
    {
        var types = new List<ushort>();
        var resolver = new SignalDns(true, true, new FakeTimeProvider(), MissingSystem, (_, type, _) =>
        {
            types.Add(type);
            return Task.FromResult(new SignalDns.DohAnswer(type == 1 ? [V4] : [V6], 1));
        });
        CollectionAssert.AreEqual(new[] { V6, V4 }, await resolver.ResolveAsync(Host, [], default));
        resolver.SetIpv6Enabled(false);
        CollectionAssert.AreEqual(new[] { V4 }, await resolver.ResolveAsync(Host, [], default));
        resolver.SetIpv6Enabled(true);
        CollectionAssert.AreEqual(new[] { V6, V4 }, await resolver.ResolveAsync(Host, [], default));
        CollectionAssert.AreEqual(new ushort[] { 28, 1, 1, 28, 1 }, types);
    }

    /// <summary>Preserves the address family policy of each pending lookup across configuration changes.</summary>
    [TestMethod]
    public async Task DnsIpv6FlagSeparatesPendingLookups()
    {
        var firstResponse = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondResponse = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        var resolver = new SignalDns(true, false, new FakeTimeProvider(), (_, _) => ++calls == 1 ? firstResponse.Task : secondResponse.Task);
        Task<IPAddress[]> first = resolver.ResolveAsync(Host, [], default);
        resolver.SetIpv6Enabled(false);
        Task<IPAddress[]> second = resolver.ResolveAsync(Host, [], default);
        Assert.AreEqual(2, calls);
        firstResponse.SetResult([V4, V6]);
        CollectionAssert.AreEqual(new[] { V6, V4 }, await first);

        Task<IPAddress[]> shared = resolver.ResolveAsync(Host, [], default);
        Assert.AreEqual(2, calls);
        Assert.IsFalse(second.IsCompleted);
        Assert.IsFalse(shared.IsCompleted);
        secondResponse.SetResult([V4, V6]);
        CollectionAssert.AreEqual(new[] { V4 }, await second);
        CollectionAssert.AreEqual(new[] { V4 }, await shared);
    }

    /// <summary>Shares a successful pending lookup and starts a fresh system request after completion.</summary>
    [TestMethod]
    public async Task DnsSharesPendingLookupOnly()
    {
        int calls = 0;
        var clock = new FakeTimeProvider();
        var resolver = new SignalDns(true, false, clock, async (_, token) =>
        {
            calls++;
            await Task.Delay(TimeSpan.FromSeconds(2), clock, token);
            return [V4];
        });
        Task<IPAddress[]> first = resolver.ResolveAsync(Host, [], default);
        clock.Advance(TimeSpan.FromMilliseconds(500));
        Task<IPAddress[]> second = resolver.ResolveAsync(Host, [], default);
        clock.Advance(TimeSpan.FromMilliseconds(500));
        Task<IPAddress[]> third = resolver.ResolveAsync(Host, [], default);
        Assert.AreEqual(1, calls);
        clock.Advance(TimeSpan.FromSeconds(1));
        foreach (IPAddress[] result in await Task.WhenAll(first, second, third).WaitAsync(TimeSpan.FromSeconds(5)))
            CollectionAssert.AreEqual(new[] { V4 }, result);
        CollectionAssert.AreEqual(new[] { V4 }, await first);
        Task<IPAddress[]> lateObserver = first;
        CollectionAssert.AreEqual(new[] { V4 }, await lateObserver);

        Task<IPAddress[]> fresh = resolver.ResolveAsync(Host, [], default);
        Assert.AreEqual(2, calls);
        clock.Advance(TimeSpan.FromSeconds(2));
        CollectionAssert.AreEqual(new[] { V4 }, await fresh.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    /// <summary>Resolves both loopback families through the platform's localhost resolver.</summary>
    [TestMethod]
    public async Task SystemLocalhostLookup()
    {
        var resolver = new SignalDns(true, false, TimeProvider.System);
        CollectionAssert.AreEqual(new[] { IPAddress.IPv6Loopback, IPAddress.Loopback },
            await resolver.ResolveAsync("localhost", [], default));
    }

    /// <summary>Combines timely addresses from both families regardless of which one replies first.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task DohResponsesWithinGrace(bool ipv6First)
    {
        var clock = new FakeTimeProvider();
        int queries = 0;
        var resolver = new SignalDns(true, true, clock, MissingSystem, async (_, type, token) =>
        {
            queries++;
            bool ipv6 = type == 28;
            if (ipv6 != ipv6First)
                await Task.Delay(TimeSpan.FromMilliseconds(50), clock, token);
            return new SignalDns.DohAnswer(ipv6 ? [V6] : [V4], 60);
        });
        Task<IPAddress[]> lookup = resolver.ResolveAsync(Host, [], default);
        clock.Advance(TimeSpan.FromMilliseconds(49));
        Assert.IsFalse(lookup.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        CollectionAssert.AreEqual(new[] { V6, V4 }, await lookup.WaitAsync(TimeSpan.FromSeconds(5)));
        CollectionAssert.AreEqual(new[] { V6, V4 }, await resolver.ResolveAsync(Host, [], default));
        Assert.AreEqual(2, queries);
    }

    /// <summary>Handles lone answers and failed family responses without returning an unusable address.</summary>
    [TestMethod]
    [DataRow("only IPv4", "192.0.2.1")]
    [DataRow("late IPv6", "2001:db8::1")]
    [DataRow("both failed", "")]
    public async Task DohMissingFamily(string scenario, string expected)
    {
        var clock = new FakeTimeProvider();
        var resolver = new SignalDns(true, true, clock, MissingSystem, async (_, type, token) =>
        {
            if (type == 1 && scenario == "only IPv4")
                return new SignalDns.DohAnswer([V4], 60);
            if (type == 28 && scenario == "late IPv6")
            {
                await Task.Delay(TimeSpan.FromMilliseconds(200), clock, token);
                return new SignalDns.DohAnswer([V6], 60);
            }
            throw new InvalidDataException("No DNS data from this address family.");
        });
        Task<IPAddress[]> lookup = resolver.ResolveAsync(Host, [], default);
        if (scenario == "late IPv6")
        {
            clock.Advance(TimeSpan.FromMilliseconds(199));
            Assert.IsFalse(lookup.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
        }
        CollectionAssert.AreEqual(expected.Length == 0 ? [] : new[] { IPAddress.Parse(expected) },
            await lookup.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    /// <summary>Publishes the first family after the grace period and caches both when the late reply arrives.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task DohCachesLateReply(bool ipv6First)
    {
        var clock = new FakeTimeProvider();
        // Complete the delayed reply inline so the resolver has published it before the next request.
        var late = new TaskCompletionSource<SignalDns.DohAnswer>();
        int queries = 0;
        var resolver = new SignalDns(true, true, clock, MissingSystem, (_, type, _) =>
        {
            queries++;
            bool ipv6 = type == 28;
            return ipv6 == ipv6First ? Task.FromResult(new SignalDns.DohAnswer(ipv6 ? [V6] : [V4], 60)) : late.Task;
        });
        Task<IPAddress[]> lookup = resolver.ResolveAsync(Host, [], default);
        clock.Advance(TimeSpan.FromMilliseconds(99));
        Assert.IsFalse(lookup.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        CollectionAssert.AreEqual(ipv6First ? new[] { V6 } : new[] { V4 }, await lookup.WaitAsync(TimeSpan.FromSeconds(5)));
        clock.Advance(TimeSpan.FromMilliseconds(100));
        late.SetResult(new SignalDns.DohAnswer(ipv6First ? [V4] : [V6], 60));
        CollectionAssert.AreEqual(new[] { V6, V4 }, await resolver.ResolveAsync(Host, [], default));
        Assert.AreEqual(2, queries);
    }

    /// <summary>Allows a pending pre-change lookup to finish but prevents it from repopulating the cache.</summary>
    [TestMethod]
    public async Task DohDoesNotCachePreChangeReply()
    {
        var firstResponse = new TaskCompletionSource<SignalDns.DohAnswer>(TaskCreationOptions.RunContinuationsAsynchronously);
        int queries = 0;
        var resolver = new SignalDns(true, true, new FakeTimeProvider(), MissingSystem, (_, type, _) =>
            type == 28 ? Task.FromResult(new SignalDns.DohAnswer([V6], 60)) :
                ++queries == 1 ? firstResponse.Task : Task.FromResult(new SignalDns.DohAnswer([Static], 60)));
        Task<IPAddress[]> first = resolver.ResolveAsync(Host, [], default);
        resolver.OnNetworkChanged();
        firstResponse.SetResult(new SignalDns.DohAnswer([V4], 60));
        CollectionAssert.AreEqual(new[] { V6, V4 }, await first);
        CollectionAssert.AreEqual(new[] { V6, Static }, await resolver.ResolveAsync(Host, [], default));
        Assert.AreEqual(2, queries);
    }

    /// <summary>Tries only permitted DNS server addresses and surfaces the connection failure.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task DohServerAddressPolicy(bool ipv6Enabled)
    {
        var clock = new FakeTimeProvider();
        var attempts = new List<IPAddress>();
        var resolver = new SignalDns(ipv6Enabled, true, clock);
        Task<MemoryStream> connection = resolver.ConnectDohAsync<MemoryStream>(ipv6Enabled, (ip, _) =>
        {
            attempts.Add(ip);
            return Task.FromException<MemoryStream>(new IOException("DNS transport failed."));
        });
        clock.Advance(TimeSpan.FromMilliseconds(300));
        var error = await Assert.ThrowsExactlyAsync<IOException>(async () => await connection.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.AreEqual("DNS transport failed.", error.Message);
        IPAddress[] expected = ipv6Enabled ? [IPAddress.Parse("2606:4700:4700::1111"), IPAddress.Parse("1.1.1.1")] : [IPAddress.Parse("1.1.1.1")];
        CollectionAssert.AreEqual(expected, attempts);
    }

    /// <summary>Tries the other DNS server after the first connection loses its preferred interface.</summary>
    [TestMethod]
    public async Task DohRetriesAfterInterfaceChange()
    {
        var clock = new FakeTimeProvider();
        var attempts = new List<IPAddress>();
        var resolver = new SignalDns(true, true, clock);
        var connection = resolver.ConnectDohAsync<MemoryStream>(true, (ip, _) =>
        {
            attempts.Add(ip);
            return ip.AddressFamily == AddressFamily.InterNetworkV6
                ? Task.FromException<MemoryStream>(new RouteInterfaceChangedException())
                : Task.FromResult(new MemoryStream());
        });
        clock.Advance(TimeSpan.FromMilliseconds(300));
        await using var opened = await connection.WaitAsync(TimeSpan.FromSeconds(5));
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("2606:4700:4700::1111"), IPAddress.Parse("1.1.1.1") }, attempts);
    }

    /// <summary>Does not cache when a family fails or IPv6 is disabled.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task DohRequeriesAfterSingleFamilyAnswer(bool ipv6)
    {
        int ipv4Queries = 0;
        int ipv6Queries = 0;
        var resolver = new SignalDns(ipv6, true, new FakeTimeProvider(), MissingSystem, (_, type, _) =>
        {
            if (type == 28)
                return ++ipv6Queries == 1
                    ? Task.FromException<SignalDns.DohAnswer>(new InvalidDataException("Temporary failure."))
                    : Task.FromResult(new SignalDns.DohAnswer([V6], 60));
            ipv4Queries++;
            return Task.FromResult(new SignalDns.DohAnswer([V4], 60));
        });
        CollectionAssert.AreEqual(new[] { V4 }, await resolver.ResolveAsync(Host, [], default));
        IPAddress[] expected = ipv6 ? [V6, V4] : [V4];
        CollectionAssert.AreEqual(expected, await resolver.ResolveAsync(Host, [], default));
        Assert.AreEqual(2, ipv4Queries);
        Assert.AreEqual(ipv6 ? 2 : 0, ipv6Queries);
    }

    /// <summary>Collapses notifications during the first virtual second and accepts the boundary.</summary>
    [TestMethod]
    public void NetworkChangeDebouncesRouteResets()
    {
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions { TimeProvider = clock };
        var network = new SignalNetwork(SignalEnvironment.Production, options);
        var first = options.Routes.Changed;
        network.NotifyNetworkChanged();
        Assert.IsFalse(first.IsCompleted);
        clock.Advance(TimeSpan.FromSeconds(1));
        network.NotifyNetworkChanged();
        Assert.IsTrue(first.IsCompleted);
        var next = options.Routes.Changed;
        clock.Advance(TimeSpan.FromMilliseconds(999));
        network.NotifyNetworkChanged();
        Assert.IsFalse(next.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        network.NotifyNetworkChanged();
        Assert.IsTrue(next.IsCompleted);
    }

    /// <summary>Prefers the DNS server that succeeded when the next connection starts.</summary>
    [TestMethod]
    public async Task DohServerOutcomesAffectNextLookup()
    {
        var clock = new FakeTimeProvider();
        var attempts = new List<IPAddress>();
        var resolver = new SignalDns(true, true, clock);
        Task<MemoryStream> Connect(IPAddress ip, CancellationToken _)
        {
            attempts.Add(ip);
            return ip.AddressFamily == AddressFamily.InterNetworkV6
                ? Task.FromException<MemoryStream>(new IOException("IPv6 DNS transport failed."))
                : Task.FromResult(new MemoryStream());
        }
        for (int i = 0; i < 2; i++)
        {
            Task<MemoryStream> connection = resolver.ConnectDohAsync<MemoryStream>(true, Connect);
            clock.Advance(TimeSpan.FromMilliseconds(300));
            await using var opened = await connection.WaitAsync(TimeSpan.FromSeconds(5));
        }
        IPAddress v4 = IPAddress.Parse("1.1.1.1");
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("2606:4700:4700::1111"), v4, v4 }, attempts);
    }

    /// <summary>Uses the smallest address TTL and clamps the lifetime of a cached result to five minutes.</summary>
    [TestMethod]
    [DataRow(1, 1)]
    [DataRow(75, 75)]
    [DataRow(3000, 300)]
    public async Task CachedResultExpires(int responseTtl, int cacheTtl)
    {
        var clock = new FakeTimeProvider();
        int requests = 0;
        var resolver = new SignalDns(true, true, clock, MissingSystem, (_, type, _) =>
        {
            if (type == 28)
                return Task.FromResult(new SignalDns.DohAnswer([V6], (uint)responseTtl + 1));
            requests++;
            return Task.FromResult(new SignalDns.DohAnswer(requests == 1 ? [V4] : [Static], (uint)responseTtl));
        });
        var first = await resolver.ResolveWithSourceAsync(Host, [], default);
        CollectionAssert.AreEqual(new[] { V6, V4 }, first.Addresses);
        Assert.AreEqual(SignalDnsSource.DnsOverHttpsLookup, first.Source);
        clock.Advance(TimeSpan.FromSeconds(cacheTtl));
        var cached = await resolver.ResolveWithSourceAsync(Host, [], default);
        CollectionAssert.AreEqual(new[] { V6, V4 }, cached.Addresses);
        Assert.AreEqual(SignalDnsSource.Cache, cached.Source);
        Assert.AreEqual(1, requests);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        CollectionAssert.AreEqual(new[] { V6, Static }, await resolver.ResolveAsync(Host, [], default));
        Assert.AreEqual(2, requests);
        resolver.OnNetworkChanged();
        await resolver.ResolveAsync(Host, [], default);
        Assert.AreEqual(3, requests);
    }

    /// <summary>Shuffles the static families once per resolver while retaining every address.</summary>
    [TestMethod]
    public async Task StaticFallbackUsesStablePermutation()
    {
        string[] configured = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4",
            "2001:db8::1", "2001:db8::2", "2001:db8::3"];
        var addresses = configured.Select(IPAddress.Parse).ToArray();
        var clock = new FakeTimeProvider();
        var first = new SignalDns(true, false, clock, MissingSystem, fallbackRandom: new Random(73));
        var sameSeed = new SignalDns(true, false, clock, MissingSystem, fallbackRandom: new Random(73));
        var answer = await first.ResolveAsync(Host, addresses, default);
        CollectionAssert.AreEquivalent(addresses, answer);
        CollectionAssert.AreNotEqual(new[] { addresses[4], addresses[0], addresses[5], addresses[1],
            addresses[6], addresses[2], addresses[3] }, answer);
        first.OnNetworkChanged();
        CollectionAssert.AreEqual(answer, await first.ResolveAsync(Host, addresses, default));
        CollectionAssert.AreEqual(answer, await sameSeed.ResolveAsync(Host, addresses, default));
    }

    /// <summary>Shares the system lookup across callers and applies the resolver deadlines in order.</summary>
    [TestMethod]
    public async Task LookupSequenceAndJoining()
    {
        var clock = new FakeTimeProvider();
        var dohStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int systemRequests = 0;
        int dohRequests = 0;
        var resolver = new SignalDns(false, true, clock, async (_, token) =>
        {
            systemRequests++;
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return [];
        }, async (_, _, token) =>
        {
            dohRequests++;
            dohStarted.SetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return new SignalDns.DohAnswer([], 0);
        });

        using var caller = new CancellationTokenSource();
        Task<IPAddress[]> first = resolver.ResolveAsync(Host, [], caller.Token);
        Task<IPAddress[]> second = resolver.ResolveAsync(Host, [Static], default);
        await caller.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await first);
        Assert.AreEqual(1, systemRequests);
        clock.Advance(TimeSpan.FromMilliseconds(4999));
        Assert.AreEqual(0, dohRequests);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await dohStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.AreEqual(1, dohRequests);
        clock.Advance(TimeSpan.FromMilliseconds(9999));
        Assert.IsFalse(second.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        CollectionAssert.AreEqual(new[] { Static }, await second.WaitAsync(TimeSpan.FromSeconds(5)));
        clock.Advance(TimeSpan.FromSeconds(30));
    }

    /// <summary>Returns the first family after the 100 ms grace period when the second family is delayed.</summary>
    [TestMethod]
    public async Task ReturnsFirstFamilyAfterGracePeriod()
    {
        var clock = new FakeTimeProvider();
        var resolver = new SignalDns(true, true, clock, MissingSystem, async (_, type, token) =>
        {
            if (type == 1)
                return new SignalDns.DohAnswer([V4], 75);
            await Task.Delay(TimeSpan.FromSeconds(5), clock, token);
            return new SignalDns.DohAnswer([V6], 75);
        });
        Task<IPAddress[]> lookup = resolver.ResolveAsync(Host, [], default);
        clock.Advance(TimeSpan.FromMilliseconds(99));
        Assert.IsFalse(lookup.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        CollectionAssert.AreEqual(new[] { V4 }, await lookup.WaitAsync(TimeSpan.FromSeconds(5)));
        clock.Advance(TimeSpan.FromSeconds(5));
    }

    /// <summary>Reads the minimum TTL across both A records in the wire response.</summary>
    [TestMethod]
    public void ReadsMinimumAddressTtl()
    {
        byte[] query = SignalDns.BuildQuery("chat.signal.org", 1);
        BinaryPrimitives.WriteUInt16BigEndian(query, 0xabcd);
        byte[] response = [.. query, .. new byte[32]];
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 2;
        WriteAnswer(response.AsSpan(query.Length), V4, 2);
        WriteAnswer(response.AsSpan(query.Length + 16), Static, 1);
        SignalDns.DohAnswer answer = SignalDns.ReadAnswer(query, response, 1);
        CollectionAssert.AreEqual(new[] { V4, Static }, answer.Addresses);
        Assert.AreEqual(1U, answer.TtlSeconds);

        static void WriteAnswer(Span<byte> record, IPAddress address, uint ttl)
        {
            new byte[] { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4 }.CopyTo(record);
            BinaryPrimitives.WriteUInt32BigEndian(record[6..], ttl);
            address.GetAddressBytes().CopyTo(record[12..]);
        }
    }

    /// <summary>Reads both uncompressed and compressed names before the corresponding address records.</summary>
    [TestMethod]
    public void CompressedDnsOwnerName()
    {
        byte[] query = SignalDns.BuildQuery("signal.org", 1);
        byte[] data = [0, 1, 0, 1, 0, 0, 0, 2, 0, 4, 192, 0, 2, 1];
        byte[] response = [.. ResponseHeader(query, 2), 6, .. "signal"u8, 3, .. "org"u8, 0, .. data,
            0xc0, 12, .. data];
        var answer = SignalDns.ReadAnswer(query, response, 1);
        CollectionAssert.AreEqual(new[] { V4, V4 }, answer.Addresses);
        Assert.AreEqual(2U, answer.TtlSeconds);
    }

    /// <summary>Rejects compressed owner names that point to an invalid target.</summary>
    [TestMethod]
    [DataRow(20)]
    [DataRow(250)]
    public void InvalidCompressedDnsOwnerName(int target)
    {
        byte[] query = SignalDns.BuildQuery("signal.org", 1);
        byte[] response = [.. ResponseHeader(query, 1), 0xc0, (byte)target, 0, 1, 0, 1, 0, 0, 0, 2, 0, 4, 192, 0, 2, 1];
        Assert.AreEqual("Invalid DNS response name.",
            Assert.ThrowsExactly<InvalidDataException>(() => SignalDns.ReadAnswer(query, response, 1)).Message);
    }

    /// <summary>Checks the maximum number of compression pointers that can resolve a DNS owner name.</summary>
    [TestMethod]
    [DataRow(127, true)]
    [DataRow(128, false)]
    public void DnsCompressionDepth(int depth, bool valid)
    {
        byte[] query = SignalDns.BuildQuery("a", 1);
        var response = new List<byte>(ResponseHeader(query, depth));
        int target = 12;
        for (int i = 1; i < depth; i++)
        {
            response.AddRange([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 100, 0, 2]);
            int current = response.Count;
            response.AddRange(Pointer(target));
            target = current;
        }
        response.AddRange(Pointer(target));
        response.AddRange([0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
        byte[] packet = response.ToArray();
        if (valid)
            CollectionAssert.AreEqual(new[] { V4 }, SignalDns.ReadAnswer(query, packet, 1).Addresses);
        else
            Assert.AreEqual("Invalid DNS response name.",
                Assert.ThrowsExactly<InvalidDataException>(() => SignalDns.ReadAnswer(query, packet, 1)).Message);

        static byte[] Pointer(int offset) => [(byte)(0xc0 | (offset >> 8)), (byte)offset];
    }

    /// <summary>Detects the well-known DNS64 prefix only on IPv6 results.</summary>
    [TestMethod]
    [DataRow("64:ff9b::c000:201", true)]
    [DataRow("64:ff9b:1::c000:201", false)]
    [DataRow("::ffff:192.0.2.1", false)]
    [DataRow("192.0.2.1", false)]
    public void Dns64Prefix(string ip, bool expected) =>
        Assert.AreEqual(expected, SignalDns.HasDns64Prefix(IPAddress.Parse(ip)));

    private static byte[] ResponseHeader(byte[] query, int answers)
    {
        byte[] response = (byte[])query.Clone();
        response[2] = 0x81;
        response[3] = 0x80;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6), (ushort)answers);
        return response;
    }

    private static Task<IPAddress[]> MissingSystem(string _, CancellationToken token) =>
        Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound));
}
