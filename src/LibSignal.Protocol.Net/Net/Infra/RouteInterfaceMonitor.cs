// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/connect/interface_monitor.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class RouteInterfaceChangedException() : IOException("The preferred network interface changed while connecting.");

internal sealed class RouteInterfaceMonitor(TimeProvider clock, RouteHistory history,
    Func<IPAddress, IPAddress>? selectAddress = null, TimeSpan? pollInterval = null, TimeSpan? postChangeTimeout = null)
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan PostChangeTimeout = TimeSpan.FromSeconds(1);
    private readonly Func<IPAddress, IPAddress> selectAddress = selectAddress ?? PreferredAddress;

    internal async Task<T> ConnectAsync<T>(IPAddress target, Func<CancellationToken, Task<T>> connect, CancellationToken token)
        where T : IAsyncDisposable
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task changed = history.Changed;
        IPAddress initial = selectAddress(target);
        Task<T> connection = connect(stop.Token);
        if (connection.IsCompleted)
            return await connection.ConfigureAwait(false);

        Task monitor = MonitorAsync(target, initial, changed, stop.Token);
        try
        {
            if (await Task.WhenAny(connection, monitor).ConfigureAwait(false) == connection)
                return await connection.ConfigureAwait(false);

            await monitor.ConfigureAwait(false);
            await stop.CancelAsync().ConfigureAwait(false);
            try
            {
                await using T unused = await connection.ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or
                System.Net.WebSockets.WebSocketException or System.Net.Http.HttpRequestException or
                System.Security.Authentication.AuthenticationException or TimeoutException)
            {
                // The in-progress connection was interrupted by the interface change.
            }
            throw new RouteInterfaceChangedException();
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
        }
    }

    private async Task MonitorAsync(IPAddress target, IPAddress initial, Task changed, CancellationToken token)
    {
        while (true)
        {
            using var poll = CancellationTokenSource.CreateLinkedTokenSource(token);
            Task timer = Task.Delay(pollInterval ?? PollInterval, clock, poll.Token);
            await Task.WhenAny(changed, timer).ConfigureAwait(false);
            await poll.CancelAsync().ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            changed = history.Changed;
            TimeSpan checkStarted = history.Now;
            if (initial.Equals(selectAddress(target)))
                continue;
            TimeSpan remaining = (postChangeTimeout ?? PostChangeTimeout) - (history.Now - checkStarted);
            if (remaining > TimeSpan.Zero)
                await Task.Delay(remaining, clock, token).ConfigureAwait(false);
            return;
        }
    }

    internal static IPAddress PreferredAddress(IPAddress target)
    {
        var unspecified = target.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any;
        try
        {
            using var socket = new Socket(target.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            // UDP connect selects the route locally without sending packets.
            socket.Connect(target, 443);
            return (socket.LocalEndPoint as IPEndPoint)?.Address ?? unspecified;
        }
        catch (SocketException)
        {
            return unspecified;
        }
    }
}
