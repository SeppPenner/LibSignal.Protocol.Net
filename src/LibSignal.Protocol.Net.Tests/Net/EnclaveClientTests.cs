// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/cdsi.rs and rust/net/infra/src/ws/attested.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Attest;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Cdsi;
using LibSignal.Service.Cds;
using LibSignal.Service.MockServer;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the enclave transport and the CDSI workflow with a scripted server.</summary>
[TestClass]
public sealed class EnclaveClientTests
{
    /// <summary>Checks the lookup request's big-endian ACI and E164 encodings.</summary>
    [TestMethod]
    public void SerializeLookup()
    {
        var aci = new Aci(new Guid("01020304-0506-0708-a1a2-a3a4a5a6a7a8"));
        byte[] key = Convert.FromHexString("00112233445566778899aabbccddeeff");
        var request = new CdsiLookupRequest([E164.Parse("+18005551001")], [new E164(4)], [new(aci, key)], new byte[] { 1, 2, 3 });
        byte[] expected = Convert.FromHexString(
            "0a200102030405060708a1a2a3a4a5a6a7a800112233445566778899aabbccddeeff120800000000000000041a08000000043136e7993203010203");
        CollectionAssert.AreEqual(expected, request.Serialize());
    }

    /// <summary>Checks that nil service IDs are absent and zero phone number triples are skipped.</summary>
    [TestMethod]
    public void ParseLookupEntries()
    {
        E164 number = E164.Parse("+18005551001");
        var pni = new Guid("b1b2b3b4-b5b6-b7b8-1112-131415161718");
        var aci = new Guid("01020304-0506-0708-a1a2-a3a4a5a6a7a8");
        byte[] row = [.. number.ToBigEndianBytes(), .. pni.ToByteArray(true), .. aci.ToByteArray(true)];
        byte[] absentAci = [.. number.ToBigEndianBytes(), .. pni.ToByteArray(true), .. new byte[16]];
        byte[] absentBoth = [.. number.ToBigEndianBytes(), .. new byte[32]];
        var response = new ClientResponse
        {
            E164PniAciTriples = ByteString.CopyFrom([.. row, .. new byte[40], .. absentAci, .. absentBoth]),
            DebugPermitsUsed = 7,
        };
        CdsiLookupResponse decoded = CdsiLookupResponse.Deserialize(response.ToByteArray());
        Assert.HasCount(3, decoded.Records);
        Assert.AreEqual(new CdsiRecord(number, new Aci(aci), new Pni(pni)), decoded.Records[0]);
        Assert.AreEqual(new CdsiRecord(number, null, new Pni(pni)), decoded.Records[1]);
        Assert.AreEqual(new CdsiRecord(number, null, null), decoded.Records[2]);
        Assert.AreEqual(7, decoded.DebugPermitsUsed);
        response.E164PniAciTriples = ByteString.CopyFrom(row.AsSpan(1));
        Assert.ThrowsExactly<CdsiException>(() => CdsiLookupResponse.Deserialize(response.ToByteArray()));
    }

    /// <summary>Persists the token before acknowledgement and receives a lookup response across multiple packets.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(10000)]
    public async Task LookupSuccess(int count)
    {
        using var remote = new FakeTransport();
        E164[] numbers = Enumerable.Range(1, count).Select(i => new E164((ulong)i)).ToArray();
        remote.Responses = (packet, index) =>
        {
            ClientRequest request = ClientRequest.Parser.ParseFrom(packet);
            if (index == 0)
            {
                Assert.HasCount(count * 8, request.NewE164S);
                remote.Enqueue(new ClientResponse { Token = ByteString.CopyFromUtf8("new token") });
            }
            else
            {
                Assert.IsTrue(request.TokenAck);
                byte[] triples = new byte[count * 40];
                for (int i = 0; i < count; i++)
                    numbers[i].ToBigEndianBytes().CopyTo(triples, i * 40);
                remote.Enqueue(new ClientResponse { E164PniAciTriples = ByteString.CopyFrom(triples) });
                remote.Enqueue(new ClientResponse { DebugPermitsUsed = count });
                remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Close, CloseCode: 1000));
            }
        };
        var credentials = new EnclaveAuth("test-user", "test-token");
        var service = new CdsiV2Service(async (authorization, _) =>
        {
            Assert.AreSame(credentials, authorization);
            return new CdsiClient(await remote.ConnectAsync());
        });
        CdsiLookupResponse response = await service.GetRegisteredUsersAsync(credentials,
            new CdsiLookupRequest(numbers, [], []), (issuedToken, _) =>
            {
                VerifyToken(issuedToken.ToArray());
                Assert.AreEqual(1, remote.RequestCount);
                return Task.CompletedTask;
            });
        Assert.HasCount(count, response.Records);
        Assert.AreEqual(count, response.DebugPermitsUsed);
        Assert.AreEqual(numbers[^1], response.Records[^1].Number);
    }

    /// <summary>Delivers each large CDSI protobuf as one WebSocket message containing multiple Noise packets.</summary>
    [TestMethod]
    public async Task LargeLookupUsesOneMessagePerProtobuf()
    {
        const int count = 20_000;
        using var remote = new FakeTransport();
        E164[] numbers = Enumerable.Range(1, count).Select(i => new E164((ulong)i)).ToArray();
        var access = new AciAndAccessKey[count];
        byte[] response = new byte[count * 40];
        byte[] expectedNumbers = new byte[count * 8];
        byte[] expectedPairs = new byte[count * 32];
        for (int i = 0; i < count; i++)
        {
            byte[] identifier = new byte[16];
            BinaryPrimitives.WriteUInt16BigEndian(identifier, checked((ushort)(i + 1)));
            access[i] = new AciAndAccessKey(new Aci(new Guid(identifier, bigEndian: true)), identifier);
            BinaryPrimitives.WriteUInt64BigEndian(response.AsSpan(i * 40, 8), (ulong)i + 1);
            BinaryPrimitives.WriteUInt64BigEndian(expectedNumbers.AsSpan(i * 8, 8), (ulong)i + 1);
            identifier.CopyTo(expectedPairs, i * 32);
            identifier.CopyTo(expectedPairs, i * 32 + 16);
        }
        var request = new CdsiLookupRequest(numbers, numbers, access, "valid but ignored token"u8.ToArray());
        Assert.IsGreaterThan(10 * ClientConnection.MaxPacketSize, response.Length);
        remote.Responses = (packet, index) =>
        {
            if (index == 0)
            {
                Assert.IsGreaterThan(10 * ClientConnection.MaxPacketSize, packet.Length);
                var received = ClientRequest.Parser.ParseFrom(packet);
                CollectionAssert.AreEqual(expectedNumbers, received.NewE164S.ToByteArray());
                CollectionAssert.AreEqual(expectedNumbers, received.PrevE164S.ToByteArray());
                CollectionAssert.AreEqual(expectedPairs, received.AciUakPairs.ToByteArray());
                Assert.AreEqual(ByteString.CopyFromUtf8("valid but ignored token"), received.Token);
                Assert.IsFalse(received.TokenAck);
                remote.Enqueue(new ClientResponse { Token = ByteString.CopyFromUtf8("new token") });
            }
            else
            {
                Assert.IsTrue(ClientRequest.Parser.ParseFrom(packet).TokenAck);
                remote.Enqueue(new ClientResponse { E164PniAciTriples = ByteString.CopyFrom(response), DebugPermitsUsed = 1 });
                remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Close, CloseCode: 1000));
            }
        };
        await using var client = new CdsiClient(await remote.ConnectAsync());
        VerifyToken(await client.SendRequestAsync(request));
        CdsiLookupResponse result = await client.CollectAsync();
        Assert.AreEqual(2, remote.RequestCount);
        Assert.AreEqual(1, result.DebugPermitsUsed);
        CollectionAssert.AreEqual(numbers, result.Records.Select(item => item.Number).ToArray());
    }

    /// <summary>Reads rate-limit and invalid-token errors at the respective protocol phases.</summary>
    [TestMethod]
    [DataRow(false, (ushort)4008)]
    [DataRow(true, (ushort)4008)]
    [DataRow(false, (ushort)4101)]
    [DataRow(false, (ushort)4003)]
    public async Task LookupClose(bool afterToken, ushort code)
    {
        using var remote = new FakeTransport();
        remote.Responses = (_, index) =>
        {
            if (index == 0 && afterToken)
                remote.Enqueue(new ClientResponse { Token = ByteString.CopyFromUtf8("new token") });
            else
                remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Close, CloseCode: code,
                    CloseReason: "{\"retry_after_seconds\":42}"));
        };
        await using var client = new CdsiClient(await remote.ConnectAsync());
        var request = new CdsiLookupRequest([], [], []);
        CdsiException error;
        if (afterToken)
        {
            VerifyToken(await client.SendRequestAsync(request));
            error = await Assert.ThrowsExactlyAsync<CdsiException>(() => client.CollectAsync());
        }
        else
        {
            error = await Assert.ThrowsExactlyAsync<CdsiException>(() => client.SendRequestAsync(request));
        }
        Assert.AreEqual(code, error.CloseCode);
        Assert.AreEqual(code == 4008 ? 42UL : null, error.RetryAfterSeconds);
    }

    /// <summary>Rejects unexpected text messages at the enclave boundary.</summary>
    [TestMethod]
    public async Task RejectTextFrame()
    {
        using var remote = new FakeTransport();
        remote.Responses = (_, _) => remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Text, "text"u8.ToArray()));
        await using EnclaveConnection client = await remote.ConnectAsync();
        await Assert.ThrowsExactlyAsync<IOException>(() => client.ExchangeAsync(new byte[] { 1 }));
    }

    /// <summary>Checks the timestamped OTP and authorization header against independently encoded values.</summary>
    [TestMethod]
    public void Auth()
    {
        byte[] key = Encoding.ASCII.GetBytes("key");
        var when = DateTimeOffset.FromUnixTimeSeconds(123);
        string password = EnclaveAuth.CreateOtp("abc", key, when);
        Assert.AreEqual("123:0e40121e44cad3bc3deb", password);
        Assert.AreEqual("Basic YWJjOjEyMzowZTQwMTIxZTQ0Y2FkM2JjM2RlYg==", new EnclaveAuth("abc", password).GetAuthorizationHeader());
    }

    private static void VerifyToken(byte[] token) => CollectionAssert.AreEqual("new token"u8.ToArray(), token);

    internal sealed class FakeTransport : IEnclaveTransport, IDisposable
    {
        private readonly LocalEnclaveResponder responder = new();
        private readonly Queue<EnclaveFrame> queued = new();
        private ClientConnection? server;

        internal Action<byte[], int>? Responses { get; set; }
        internal int RequestCount { get; private set; }
        internal byte[] Transcript => server!.GetHandshakeHash();

        internal Task<EnclaveConnection> ConnectAsync()
        {
            byte[] publicKey = responder.PublicKey;
            queued.Enqueue(new EnclaveFrame(WebSocketMessageType.Binary, publicKey));
            return EnclaveConnection.ConnectAsync(this, evidence => EnclaveHandshake.StartWithPinnedKey(evidence.Span, publicKey));
        }

        internal void Enqueue(EnclaveFrame frame) => queued.Enqueue(frame);

        internal void Enqueue(IMessage message) =>
            Enqueue(new EnclaveFrame(WebSocketMessageType.Binary, server!.Send(message.ToByteArray())));

        /// <inheritdoc/>
        public ValueTask SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (server is null)
            {
                var accepted = responder.Accept(message.Span);
                queued.Enqueue(new EnclaveFrame(WebSocketMessageType.Binary, accepted.Reply));
                server = accepted.Connection;
            }
            else
            {
                Responses!.Invoke(server.Receive(message.Span), RequestCount++);
            }
            return ValueTask.CompletedTask;
        }

        /// <inheritdoc/>
        public ValueTask<EnclaveFrame> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(queued.Dequeue());
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            server?.Dispose();
        }

        /// <inheritdoc/>
        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
