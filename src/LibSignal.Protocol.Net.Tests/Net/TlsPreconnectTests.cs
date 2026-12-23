// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/connect/preconnect.rs and rust/net/src/{chat,connect_state}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises TLS preconnection ownership, expiration and chat integration.</summary>
[TestClass]
public sealed class TlsPreconnectTests
{
    /// <summary>Reuses a matching connection once and opens a new connection after expiry.</summary>
    [TestMethod]
    public async Task ReusesOnlyOneUnexpiredConnection()
    {
        var clock = new FakeTimeProvider();
        var cache = new TlsPreconnectCache<int, MemoryStream>(clock);
        using var first = new MemoryStream();
        using var second = new MemoryStream();
        cache.Save(1, first, clock.GetTimestamp());
        int calls = 0;
        using var reused = await cache.ConnectAsync(1, true, Connect, default);
        Assert.AreSame(first, reused);
        Assert.AreEqual(0, calls);
        using var fresh = await cache.ConnectAsync(1, true, Connect, default);
        Assert.AreNotSame(first, fresh);
        cache.Save(2, second, clock.GetTimestamp());
        clock.Advance(TimeSpan.FromMilliseconds(1500));
        using var expired = await cache.ConnectAsync(2, true, Connect, default);
        Assert.AreNotSame(second, expired);
        Assert.IsFalse(second.CanRead);
        Assert.AreEqual(2, calls);

        ValueTask<MemoryStream> Connect(CancellationToken _)
        {
            calls++;
            return ValueTask.FromResult(new MemoryStream());
        }
    }

    /// <summary>Preserves the saved connection after bypass and failure, and releases it after a different success.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    public async Task DispositionDependsOnConnectionOutcome(int scenario)
    {
        var clock = new FakeTimeProvider();
        var cache = new TlsPreconnectCache<int, MemoryStream>(clock);
        using var saved = new MemoryStream();
        using var overwritten = new MemoryStream();
        if (scenario == 3)
            cache.Save(2, overwritten, clock.GetTimestamp());
        cache.Save(1, saved, clock.GetTimestamp());
        if (scenario == 1)
        {
            await Assert.ThrowsExactlyAsync<IOException>(async () => await cache.ConnectAsync(2, true,
                _ => ValueTask.FromException<MemoryStream>(new IOException()), default));
        }
        else
        {
            using var fresh = await cache.ConnectAsync(scenario == 0 ? 1 : 2, scenario != 0,
                _ => ValueTask.FromResult(new MemoryStream()), default);
            Assert.AreNotSame(saved, fresh);
        }
        if (scenario == 3)
            Assert.IsFalse(overwritten.CanRead);
        Assert.AreEqual(scenario < 2, saved.CanRead);
        using var next = await cache.ConnectAsync(1, true, _ => ValueTask.FromResult(new MemoryStream()), default);
        Assert.AreEqual(scenario < 2, ReferenceEquals(saved, next));
    }

    /// <summary>Disposes an older connection that finishes saving after a newer one.</summary>
    [TestMethod]
    public async Task KeepsNewerSave()
    {
        var clock = new FakeTimeProvider();
        var cache = new TlsPreconnectCache<int, MemoryStream>(clock);
        long older = clock.GetTimestamp();
        clock.Advance(TimeSpan.FromMilliseconds(1));
        using var recent = new MemoryStream();
        using var stale = new MemoryStream();
        cache.Save(1, recent, clock.GetTimestamp());
        cache.Save(2, stale, older);
        Assert.IsFalse(stale.CanRead);
        using var reused = await cache.ConnectAsync(1, true, _ => throw new InvalidOperationException(), default);
        Assert.AreSame(recent, reused);
    }

    /// <summary>Upgrades the same loopback TLS socket from the authenticated chat entry point.</summary>
    [TestMethod]
    public async Task AuthenticatedChatConsumesSavedTlsSocket()
    {
        using var server = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions
        {
            TimeProvider = clock,
            Tls = server.Trust,
            UseIpv6 = false,
            UseDnsOverHttps = false,
        };
        var upgraded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task listener = server.RunAsync(async (ssl, request, token) =>
        {
            Assert.IsTrue(request.Contains("authorization: Basic", StringComparison.OrdinalIgnoreCase));
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            upgraded.TrySetResult();
            await done.Task.WaitAsync(token);
        });
        var sockets = new SignalSockets(options, [IPAddress.Loopback]);
        await SignalWebSocket.PreconnectAsync(server.Uri, sockets, options, "test", false, server.Token);
        Assert.IsFalse(upgraded.Task.IsCompleted);
        await using var connection = await ChatConnection.ConnectAsync(server.Uri,
            new ChatConnectionOptions { Credentials = new SignalCredentials("test", "password") }, options, server.Token);
        await upgraded.Task.WaitAsync(server.Token);
        done.TrySetResult();
        await listener;
    }
}
