// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/{connect,schedule,resolve}.rs and rust/net/infra/src/tcp_ssl.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal static class RouteConnector
{
    internal static IEnumerable<IPAddress> Interleave(IEnumerable<IPAddress> candidates, bool useIpv6)
    {
        using var ipv4 = candidates.Where(ip => ip.AddressFamily == AddressFamily.InterNetwork).Distinct().GetEnumerator();
        using var ipv6 = candidates.Where(ip => ip.AddressFamily == AddressFamily.InterNetworkV6).Distinct().GetEnumerator();
        bool has4 = ipv4.MoveNext();
        bool has6 = useIpv6 && ipv6.MoveNext();
        while (has4 || has6)
        {
            if (has6)
            {
                yield return ipv6.Current;
                has6 = ipv6.MoveNext();
            }
            if (has4)
            {
                yield return ipv4.Current;
                has4 = ipv4.MoveNext();
            }
        }
    }

    internal static async Task<Stream> RaceAsync(IEnumerable<IPAddress> addresses, int port,
        CancellationToken cancellationToken)
    {
        using var attemptCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var pending = new List<Task<Stream>>();
        using var candidates = addresses.GetEnumerator();
        Exception? failure = null;
        bool hasNext = candidates.MoveNext();
        try
        {
            while (hasNext || pending.Count != 0)
            {
                if (hasNext)
                {
                    pending.Add(ConnectAsync(candidates.Current, port, attemptCancellation.Token));
                    hasNext = candidates.MoveNext();
                }
                Task? stagger = hasNext
                    ? Task.Delay(TimeSpan.FromMilliseconds(300), attemptCancellation.Token)
                    : null;
                while (pending.Count != 0)
                {
                    Task finished = await Task.WhenAny(stagger is null
                        ? pending.Cast<Task>()
                        : pending.Cast<Task>().Append(stagger)).ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    if (finished == stagger)
                        break;
                    var connection = (Task<Stream>)finished;
                    pending.Remove(connection);
                    try
                    {
                        return await connection.ConfigureAwait(false);
                    }
                    catch (SocketException error)
                    {
                        failure = error;
                        if (pending.Count == 0)
                            break;
                    }
                }
            }
        }
        finally
        {
            await attemptCancellation.CancelAsync().ConfigureAwait(false);
            foreach (Task<Stream> attempt in pending)
            {
                try
                {
                    using Stream unused = await attempt.ConfigureAwait(false);
                }
                catch (Exception error) when (error is SocketException or OperationCanceledException)
                {
                    // Another address won, or the overall connection was canceled.
                }
            }
        }
        throw new IOException("No TCP route connected.", failure);
    }

    private static async Task<Stream> ConnectAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(address, port, cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
