// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/ws/attested.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Net.WebSockets;
using System.Text;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Attest;
using LibSignal.Attest.Noise;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Attest;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the original attested connection fixtures over an upgraded localhost TLS socket.</summary>
[TestClass]
public sealed class AttestedConnectionReferenceTests
{
    /// <summary>Checks the echo, rejected evidence and wrong protobuf type using the original SGX fixtures.</summary>
    [TestMethod]
    [DataRow("echo")]
    [DataRow("handshake refused")]
    [DataRow("malformed protobuf")]
    public async Task OriginalAttestedExchange(string outcome)
    {
        byte[] evidence = SgxAttestationTests.Read("svr2.handshakestart");
        byte[] key = Convert.FromHexString(Encoding.ASCII.GetString(SgxAttestationTests.Read("cds2_test.privatekey")));
        byte[] echo = "two nibbles to a byte"u8.ToArray();
        using var remote = new LocalSignalWebSocket();
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await socket.SendAsync(evidence.AsMemory(), WebSocketMessageType.Binary, true, token);
            if (outcome == "handshake refused")
            {
                var scratch = new byte[1];
                try
                {
                    Assert.AreEqual(WebSocketMessageType.Close, (await socket.ReceiveAsync(scratch.AsMemory(), token)).MessageType);
                }
                catch (WebSocketException error) when (error.WebSocketErrorCode == WebSocketError.ConnectionClosedPrematurely)
                {
                    // Closing a failed TLS-backed handshake can terminate the stream without a WebSocket close frame.
                }
                return;
            }
            using var noise = new NoiseHandshake(NoisePattern.Nk, false, key);
            Assert.IsEmpty(noise.Read(await LocalSignalWebSocket.ReceiveAsync(socket, token)));
            await socket.SendAsync(noise.Write([]).AsMemory(), WebSocketMessageType.Binary, true, token);
            using var connection = noise.Complete();
            byte[] incoming = connection.Receive(await LocalSignalWebSocket.ReceiveAsync(socket, token));
            CollectionAssert.AreEqual(echo, incoming);
            await socket.SendAsync(connection.Send(incoming).AsMemory(), WebSocketMessageType.Binary, true, token);
        });
        var pending = SignalNetwork.ConnectEnclaveAsync(remote.Uri, [], new EnclaveAuth("test", "test"),
            new SignalNetworkOptions { Tls = remote.Trust, UseDnsOverHttps = false }, attestation =>
            {
                Assert.IsTrue(attestation.Span.SequenceEqual(evidence));
                if (outcome == "handshake refused")
                    throw new AttestationException("invalid");
                byte[] measurement = Convert.FromHexString(Encoding.ASCII.GetString(SgxAttestationTests.Read("cds2_test.mrenclave")));
                var claims = EnclaveHandshake.VerifySgx(measurement, SgxAttestationTests.Read("cds2_test.evidence"),
                    SgxAttestationTests.Read("cds2_test.endorsements"), [], DateTimeOffset.FromUnixTimeMilliseconds(1655857680000),
                    allowHistoricFixture: true);
                return new EnclaveHandshake(claims, NoisePattern.Nk);
            }, remote.Token);
        if (outcome == "handshake refused")
        {
            var failure = await Assert.ThrowsExactlyAsync<AttestationException>(() => pending);
            Assert.AreEqual("invalid", failure.Message);
        }
        else
        {
            await using var client = await pending;
            if (outcome == "malformed protobuf")
                await Assert.ThrowsExactlyAsync<InvalidProtocolBufferException>(() => client.ExchangeAsync(echo, FloatValue.Parser, remote.Token));
            else
                CollectionAssert.AreEqual(echo, (await client.ExchangeAsync(echo, remote.Token)).ToArray());
        }
        await server;
    }
}
