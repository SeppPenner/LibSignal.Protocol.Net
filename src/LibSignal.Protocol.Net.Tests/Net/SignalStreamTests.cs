// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/stream.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the loopback transport stream used by resolved routes.</summary>
[TestClass]
public sealed class SignalStreamTests
{
    /// <summary>Echoes the three original write patterns, then drains the peer after half-close.</summary>
    [TestMethod]
    public async Task OriginalDuplexStreamReadsAndWrites()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Task<TcpClient> accept = listener.AcceptTcpClientAsync(stop.Token).AsTask();
            await using var opened = await RouteConnector.ConnectTcpAsync(IPAddress.Loopback, port, TimeProvider.System, stop.Token);
            var client = Assert.IsInstanceOfType<NetworkStream>(opened);
            using var server = await accept;
            Task echo = EchoAsync(server, stop.Token);

            byte[] pattern = [1, 2, 3, 4];
            var reply = new byte[64];
            await client.WriteAsync(pattern, stop.Token);
            await client.ReadExactlyAsync(reply.AsMemory(0, 4), stop.Token);
            CollectionAssert.AreEqual(pattern, reply[..4]);

            pattern = Enumerable.Repeat((byte)1, 64).ToArray();
            await Task.WhenAll(client.WriteAsync(pattern, stop.Token).AsTask(), client.ReadExactlyAsync(reply, stop.Token).AsTask());
            CollectionAssert.AreEqual(pattern, reply);

            byte[] chunk = Enumerable.Repeat((byte)2, 16).ToArray();
            var segments = Enumerable.Repeat(new ArraySegment<byte>(chunk), 4).ToArray();
            int written = await client.Socket.SendAsync(segments, SocketFlags.None).WaitAsync(stop.Token);
            Assert.IsGreaterThan(0, written);
            Assert.IsLessThanOrEqualTo(64, written);
            await client.ReadExactlyAsync(reply.AsMemory(0, written), stop.Token);
            CollectionAssert.AreEqual(Enumerable.Repeat((byte)2, written).ToArray(), reply[..written]);

            client.Socket.Shutdown(SocketShutdown.Send);
            await echo.WaitAsync(stop.Token);
            Assert.AreEqual(0, await client.ReadAsync(reply, stop.Token));
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task EchoAsync(TcpClient peer, CancellationToken token)
    {
        await using var stream = peer.GetStream();
        byte[] buffer = new byte[32];
        int read;
        while ((read = await stream.ReadAsync(buffer, token)) != 0)
            await stream.WriteAsync(buffer.AsMemory(0, read), token);
    }
}
