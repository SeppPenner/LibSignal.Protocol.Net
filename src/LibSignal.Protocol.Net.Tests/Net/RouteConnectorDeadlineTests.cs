// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/connect/{static_tcp_timeout,variable_timeout}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks TCP and TLS connection deadlines with a deterministic clock.</summary>
[TestClass]
public sealed class RouteConnectorDeadlineTests
{
    private const string TcpTimeoutMessage = "The TCP connection timed out.";
    private const string TlsTimeoutMessage = "The TLS handshake timed out.";
    private static readonly TimeSpan TcpDeadline = TimeSpan.FromSeconds(5);

    /// <summary>Returns a successful connection as soon as the TCP attempt completes.</summary>
    [TestMethod]
    public async Task TcpSuccessReturnsImmediately()
    {
        var clock = new FakeTimeProvider();
        long start = clock.GetTimestamp();
        var delay = TimeSpan.FromMilliseconds(100);
        Task<int> pending = RouteConnector.ConnectWithDeadlineAsync(token => ConnectAfter(delay, clock, token),
            TcpDeadline, clock, default, TcpTimeoutMessage).AsTask();
        clock.Advance(delay - TimeSpan.FromMilliseconds(1));
        Assert.IsFalse(pending.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        Assert.AreEqual(42, await pending);
        Assert.AreEqual(delay, clock.GetElapsedTime(start));
    }

    /// <summary>Propagates a failing TCP connection immediately with the original socket error.</summary>
    [TestMethod]
    public async Task TcpFailureReturnsImmediately()
    {
        var clock = new FakeTimeProvider();
        long start = clock.GetTimestamp();
        var failure = new SocketException((int)SocketError.ConnectionRefused);
        Task<int> pending = RouteConnector.ConnectWithDeadlineAsync(_ => ValueTask.FromException<int>(failure),
            TcpDeadline, clock, default, TcpTimeoutMessage).AsTask();
        Assert.IsTrue(pending.IsCompleted);
        var actual = await Assert.ThrowsExactlyAsync<SocketException>(() => pending);
        Assert.AreSame(failure, actual);
        Assert.AreEqual(TimeSpan.Zero, clock.GetElapsedTime(start));
    }

    /// <summary>Aborts a pending TCP connection at the configured deadline.</summary>
    [TestMethod]
    public async Task TcpDeadlineExpires()
    {
        var clock = new FakeTimeProvider();
        long start = clock.GetTimestamp();
        Task<int> pending = RouteConnector.ConnectWithDeadlineAsync(token => ConnectAfter(TimeSpan.FromSeconds(10), clock, token),
            TcpDeadline, clock, default, TcpTimeoutMessage).AsTask();
        clock.Advance(TcpDeadline - TimeSpan.FromMilliseconds(1));
        Assert.IsFalse(pending.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        var error = await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending);
        Assert.AreEqual(TcpTimeoutMessage, error.Message);
        Assert.AreEqual(TcpDeadline, clock.GetElapsedTime(start));
    }

    /// <summary>Applies the minimum TLS timeout or five times the measured transport duration.</summary>
    [TestMethod]
    [DataRow(300, 500, 100, 1500, true)]
    [DataRow(1, 1001, 1000, 1000, false)]
    [DataRow(300, 1600, 100, 1500, false)]
    public async Task TlsDeadlineUsesTransportDuration(int transportMs, int handshakeMs, int minimumMs, int timeoutMs, bool succeeds)
    {
        var clock = new FakeTimeProvider();
        long start = clock.GetTimestamp();
        clock.Advance(TimeSpan.FromMilliseconds(transportMs));
        var timeout = RouteConnector.TlsTimeout(clock.GetElapsedTime(start), TimeSpan.FromMilliseconds(minimumMs));
        Assert.AreEqual(TimeSpan.FromMilliseconds(timeoutMs), timeout);
        Task<int> pending = RouteConnector.ConnectWithDeadlineAsync(
            token => ConnectAfter(TimeSpan.FromMilliseconds(handshakeMs), clock, token), timeout, clock, default, TlsTimeoutMessage).AsTask();
        int elapsedMs = succeeds ? handshakeMs : timeoutMs;
        clock.Advance(TimeSpan.FromMilliseconds(elapsedMs - 1));
        Assert.IsFalse(pending.IsCompleted);
        clock.Advance(TimeSpan.FromMilliseconds(1));
        if (succeeds)
            Assert.AreEqual(42, await pending);
        else
        {
            var error = await Assert.ThrowsExactlyAsync<TimeoutException>(() => pending);
            Assert.AreEqual(TlsTimeoutMessage, error.Message);
        }
        Assert.AreEqual(TimeSpan.FromMilliseconds(transportMs + elapsedMs), clock.GetElapsedTime(start));
    }

    /// <summary>Preserves caller cancellation instead of reporting a connection deadline.</summary>
    [TestMethod]
    public async Task CallerCancellationIsPreserved()
    {
        var clock = new FakeTimeProvider();
        using var caller = new CancellationTokenSource();
        Task<int> pending = RouteConnector.ConnectWithDeadlineAsync(token => ConnectAfter(TimeSpan.FromSeconds(10), clock, token),
            TcpDeadline, clock, caller.Token, TcpTimeoutMessage).AsTask();
        caller.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => pending);
    }

    private static async ValueTask<int> ConnectAfter(TimeSpan duration, TimeProvider clock, CancellationToken token)
    {
        await Task.Delay(duration, clock, token);
        return 42;
    }
}
