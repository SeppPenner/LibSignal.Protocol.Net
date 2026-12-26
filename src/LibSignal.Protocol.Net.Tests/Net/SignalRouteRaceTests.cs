// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the upstream route scheduling and result selection using virtual time.</summary>
[TestClass]
public sealed class SignalRouteRaceTests
{
    /// <summary>Keeps pending contenders staggered and returns the first successful route with completed outcomes.</summary>
    [TestMethod]
    public async Task OriginalFirstSuccessfulRoute()
    {
        using var fixture = new RaceFixture();
        Task<Stream> race = fixture.Start(SingleAddressGroups(7));
        Attempt a = await fixture.ExpectAsync("3fff::1", 0);
        fixture.Advance(500);
        Attempt b = await fixture.ExpectAsync("3fff::2", 500);
        fixture.Advance(500);
        a.Fail();
        Attempt c = await fixture.ExpectAsync("3fff::3", 1000);
        fixture.Advance(500);
        b.Fail();
        Attempt d = await fixture.ExpectAsync("3fff::4", 1500);
        fixture.Advance(500);
        c.Fail();
        Attempt winner = await fixture.ExpectAsync("3fff::5", 2000);
        fixture.Advance(500);
        d.Fail();
        Attempt pending = await fixture.ExpectAsync("3fff::6", 2500);
        fixture.Advance(500);
        using var connection = new MemoryStream();
        winner.Reply.SetResult(connection);
        Assert.AreSame(connection, await race.WaitAsync(fixture.Token));
        Assert.IsTrue(pending.Token.IsCancellationRequested);
        Assert.IsFalse(pending.Reply.Task.IsCompleted);
        foreach (Attempt failed in new[] { a, b, c, d })
            Assert.IsGreaterThan(TimeSpan.Zero, fixture.Delay(failed.Key));
        Assert.AreEqual(TimeSpan.Zero, fixture.Delay(winner.Key));
        Assert.AreEqual(TimeSpan.Zero, fixture.Delay(pending.Key));
    }

    /// <summary>Interleaves all six original IPv6 results across the three resolved routes.</summary>
    [TestMethod]
    public async Task OriginalResolvedRouteInterleave()
    {
        using var fixture = new RaceFixture();
        Task<Stream> race = fixture.Start([["3fff::1:1", "3fff::1:2", "3fff::1:3"], ["3fff::2:1", "3fff::2:2"], ["3fff::3:1"]]);
        var addresses = new[] { "3fff::1:1", "3fff::2:1", "3fff::3:1", "3fff::1:2", "3fff::2:2", "3fff::1:3" };
        for (int i = 0; i < addresses.Length; i++)
        {
            if (i is 3 or 5)
                fixture.Advance(300);
            (await fixture.ExpectAsync(addresses[i], i < 3 ? 0 : i < 5 ? 300 : 600)).Fail();
        }
        await Assert.ThrowsExactlyAsync<IOException>(() => race.WaitAsync(fixture.Token));
        Assert.IsFalse(fixture.MoreAttempts);
    }

    /// <summary>Completes route C even while A and B have no replies.</summary>
    [TestMethod]
    public async Task OriginalRoutesCanRemainPending()
    {
        using var fixture = new RaceFixture();
        Task<Stream> race = fixture.Start(SingleAddressGroups(3));
        Attempt a = await fixture.ExpectAsync("3fff::1", 0);
        fixture.Advance(500);
        Attempt b = await fixture.ExpectAsync("3fff::2", 500);
        fixture.Advance(1000);
        Attempt c = await fixture.ExpectAsync("3fff::3", 1500);
        using var result = new MemoryStream();
        c.Reply.SetResult(result);
        Assert.AreSame(result, await race.WaitAsync(fixture.Token));
        Assert.IsTrue(a.Token.IsCancellationRequested);
        Assert.IsTrue(b.Token.IsCancellationRequested);
        Assert.IsFalse(a.Reply.Task.IsCompleted);
        Assert.IsFalse(b.Reply.Task.IsCompleted);
    }

    /// <summary>Brings route C forward from 1,500 to 1,000 ms when route A fails at 750 ms.</summary>
    [TestMethod]
    public async Task OriginalStaggerAdaptsToCompletion()
    {
        using var fixture = new RaceFixture();
        Task<Stream> race = fixture.Start(SingleAddressGroups(3));
        Attempt a = await fixture.ExpectAsync("3fff::1", 0);
        fixture.Advance(500);
        Attempt b = await fixture.ExpectAsync("3fff::2", 500);
        fixture.Advance(250);
        a.Fail();
        fixture.Advance(249);
        Assert.IsFalse(fixture.MoreAttempts);
        fixture.Advance(1);
        Attempt c = await fixture.ExpectAsync("3fff::3", 1000);
        c.Fail();
        b.Fail();
        await Assert.ThrowsExactlyAsync<IOException>(() => race.WaitAsync(fixture.Token));
    }

    /// <summary>Reports the first-started failure even after the six later routes finish first.</summary>
    [TestMethod]
    public async Task OriginalFallbackAfterAllFailures()
    {
        using var fixture = new RaceFixture();
        Task<Stream> race = fixture.Start(SingleAddressGroups(7));
        Attempt a = await fixture.ExpectAsync("3fff::1", 0);
        var failed = new List<Attempt> { a };
        for (int i = 1; i < 7; i++)
        {
            fixture.Advance(500);
            Attempt attempt = await fixture.ExpectAsync($"3fff::{i + 1}", i * 500);
            attempt.Fail();
            failed.Add(attempt);
        }
        Assert.IsFalse(race.IsCompleted);
        var smallest = new IOException("A");
        a.Reply.SetException(smallest);
        Assert.AreSame(smallest, await Assert.ThrowsExactlyAsync<IOException>(() => race.WaitAsync(fixture.Token)));
        foreach (Attempt attempt in failed)
            Assert.IsGreaterThan(TimeSpan.Zero, fixture.Delay(attempt.Key));
    }

    /// <summary>Prioritizes a fatal error or a successful result over an earlier fallback.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalFallbackPrecedence(bool success)
    {
        using var fixture = new RaceFixture();
        var fatal = new IOException("Fatal");
        Task<Stream> race = fixture.Start(SingleAddressGroups(3), error => ReferenceEquals(error, fatal));
        Attempt a = await fixture.ExpectAsync("3fff::1", 0);
        a.Fail();
        Attempt b = await fixture.ExpectAsync("3fff::2", 0);
        if (success)
        {
            using var result = new MemoryStream();
            b.Reply.SetResult(result);
            Assert.AreSame(result, await race.WaitAsync(fixture.Token));
        }
        else
        {
            b.Reply.SetException(fatal);
            Assert.AreSame(fatal, await Assert.ThrowsExactlyAsync<IOException>(() => race.WaitAsync(fixture.Token)));
        }
        Assert.IsFalse(fixture.MoreAttempts);
        Assert.IsGreaterThan(TimeSpan.Zero, fixture.Delay(a.Key));
        Assert.AreEqual(TimeSpan.Zero, fixture.Delay(b.Key));
    }

    private static string[][] SingleAddressGroups(int count) =>
        Enumerable.Range(1, count).Select(i => new[] { $"3fff::{i}" }).ToArray();

    private sealed record Attempt(RouteHistory.RouteKey Key, TimeSpan Started, CancellationToken Token,
        TaskCompletionSource<Stream> Reply)
    {
        internal void Fail() => Reply.SetException(new IOException("The fixture route failed."));
    }

    private sealed class RaceFixture : IDisposable
    {
        private readonly FakeTimeProvider clock = new();
        private readonly RouteHistory history;
        private readonly Channel<Attempt> attempts = Channel.CreateUnbounded<Attempt>();
        private readonly CancellationTokenSource stop = new(TimeSpan.FromSeconds(5));

        internal RaceFixture() => history = new RouteHistory(clock);

        internal bool MoreAttempts => attempts.Reader.TryPeek(out _);
        internal CancellationToken Token => stop.Token;

        internal Task<Stream> Start(string[][] groups, Func<Exception, bool>? isFatal = null)
        {
            var providers = groups.Select((addresses, i) => (Func<CancellationToken, Task<RouteConnector.Candidate<Stream>[]>>)(_ =>
                Task.FromResult(addresses.Select(address =>
                {
                    var key = new RouteHistory.RouteKey(((char)('A' + i)).ToString(), 443, address);
                    return new RouteConnector.Candidate<Stream>(key, token =>
                    {
                        var reply = new TaskCompletionSource<Stream>(TaskCreationOptions.RunContinuationsAsynchronously);
                        attempts.Writer.TryWrite(new Attempt(key, history.Now, token, reply));
                        return reply.Task.WaitAsync(token);
                    });
                }).ToArray()))).ToArray();
            return RouteConnector.RaceAsync(providers, clock, history, stop.Token, isFatal);
        }

        internal void Advance(int milliseconds) => clock.Advance(TimeSpan.FromMilliseconds(milliseconds));

        internal TimeSpan Delay(RouteHistory.RouteKey key) => history.Delay(key, history.Now);

        internal async Task<Attempt> ExpectAsync(string address, int milliseconds)
        {
            Attempt attempt = await attempts.Reader.ReadAsync(stop.Token);
            Assert.AreEqual(address, attempt.Key.Address);
            Assert.AreEqual(TimeSpan.FromMilliseconds(milliseconds), attempt.Started);
            return attempt;
        }

        public void Dispose()
        {
            stop.Cancel();
            stop.Dispose();
        }
    }
}
