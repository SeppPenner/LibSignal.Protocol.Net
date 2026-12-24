// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/dns.rs and rust/net/infra/src/dns/{custom_resolver,dns_message}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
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

    /// <summary>Uses the smallest address TTL and clamps the lifetime of a cached result to five minutes.</summary>
    [TestMethod]
    [DataRow(75, 75)]
    [DataRow(3000, 300)]
    public async Task CachedResultExpires(int responseTtl, int cacheTtl)
    {
        var clock = new FakeTimeProvider();
        int requests = 0;
        var resolver = new SignalDns(false, true, clock, MissingSystem, (_, type, _) =>
        {
            Assert.AreEqual((ushort)1, type);
            requests++;
            return Task.FromResult(new SignalDns.DohAnswer([V4], (uint)responseTtl));
        });
        CollectionAssert.AreEqual(new[] { V4 }, await resolver.ResolveAsync(Host, [], default));
        clock.Advance(TimeSpan.FromSeconds(cacheTtl));
        CollectionAssert.AreEqual(new[] { V4 }, await resolver.ResolveAsync(Host, [], default));
        Assert.AreEqual(1, requests);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        await resolver.ResolveAsync(Host, [], default);
        Assert.AreEqual(2, requests);
        resolver.OnNetworkChanged();
        await resolver.ResolveAsync(Host, [], default);
        Assert.AreEqual(3, requests);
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
        byte[] query = SignalDns.BuildQuery(Host, 1);
        byte[] response = [.. query, .. new byte[32]];
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 2;
        WriteAnswer(response.AsSpan(query.Length), V4, 200);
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

    /// <summary>Detects the well-known DNS64 prefix only on IPv6 results.</summary>
    [TestMethod]
    [DataRow("64:ff9b::c000:201", true)]
    [DataRow("64:ff9b:1::c000:201", false)]
    [DataRow("::ffff:192.0.2.1", false)]
    [DataRow("192.0.2.1", false)]
    public void Dns64Prefix(string ip, bool expected) =>
        Assert.AreEqual(expected, SignalDns.HasDns64Prefix(IPAddress.Parse(ip)));

    private static Task<IPAddress[]> MissingSystem(string _, CancellationToken token) =>
        Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound));
}
