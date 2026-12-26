// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/cdsi.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Net;
using System.Net.WebSockets;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Cdsi;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks the original CDSI wire fixture and its rate-limit outcomes.</summary>
[TestClass]
public sealed class CdsiReferenceTests
{
    /// <summary>Parses four exact original lookup triples and retains their permits count.</summary>
    [TestMethod]
    public void OriginalLookupTriples()
    {
        var aci = new Aci(new Guid("01020304-0506-0708-a1a2-a3a4a5a6a7a8"));
        var pni = new Pni(new Guid("b1b2b3b4-b5b6-b7b8-1112-131415161718"));
        const string row = "000000043136e799b1b2b3b4b5b6b7b811121314151617180102030405060708a1a2a3a4a5a6a7a8";
        var payload = new ClientResponse
        {
            E164PniAciTriples = ByteString.CopyFrom(Convert.FromHexString(string.Concat(Enumerable.Repeat(row, 4)))), DebugPermitsUsed = 42,
        };
        var decoded = CdsiLookupResponse.Deserialize(payload.ToByteArray());
        Assert.AreEqual(42, decoded.DebugPermitsUsed);
        CollectionAssert.AreEqual(Enumerable.Repeat(new CdsiRecord(E164.Parse("+18005551001"), aci, pni), 4).ToArray(),
            decoded.Records.ToArray());
    }

    /// <summary>Serializes all five original phone numbers in exact big-endian order.</summary>
    [TestMethod]
    public void OriginalLookupNumbers()
    {
        E164[] numbers = Enumerable.Range(0, 5).Select(index => new E164(18005551001UL + (ulong)index)).ToArray();
        byte[] expected = Convert.FromHexString("000000043136e799000000043136e79a000000043136e79b000000043136e79c000000043136e79d");
        var request = ClientRequest.Parser.ParseFrom(new CdsiLookupRequest(numbers, numbers, []).Serialize());
        CollectionAssert.AreEqual(expected, request.NewE164S.ToByteArray());
        CollectionAssert.AreEqual(expected, request.PrevE164S.ToByteArray());
    }

    /// <summary>Serializes all five original account identifiers and access key pairs without changing their order.</summary>
    [TestMethod]
    public void OriginalLookupAccessKeys()
    {
        var pairs = Enumerable.Range(1, 5).Select(index => new AciAndAccessKey(
            new Aci(new Guid(Enumerable.Repeat((byte)(0x80 | index), 16).ToArray())), Enumerable.Repeat((byte)index, 16).ToArray())).ToArray();
        byte[] expected = Convert.FromHexString(
            "8181818181818181818181818181818101010101010101010101010101010101" +
            "8282828282828282828282828282828202020202020202020202020202020202" +
            "8383838383838383838383838383838303030303030303030303030303030303" +
            "8484848484848484848484848484848404040404040404040404040404040404" +
            "8585858585858585858585858585858505050505050505050505050505050505");
        var request = ClientRequest.Parser.ParseFrom(new CdsiLookupRequest([], [], pairs).Serialize());
        CollectionAssert.AreEqual(expected, request.AciUakPairs.ToByteArray());
    }

    /// <summary>Checks the original successful exchange and the exact rate-limit and invalid-token close variants.</summary>
    [TestMethod]
    [DataRow("success", 0ul)]
    [DataRow("initial limit", 12345ul)]
    [DataRow("ack limit", 513ul)]
    [DataRow("invalid token", 0ul)]
    public async Task OriginalLookupSequence(string scenario, ulong retry)
    {
        using var remote = new EnclaveClientTests.FakeTransport();
        string token = scenario == "invalid token" ? "invalid token" : "valid but ignored token";
        var number = new E164(18005550101);
        var aci = new Aci(new Guid(Enumerable.Repeat((byte)'a', 16).ToArray()));
        var pni = new Pni(new Guid(Enumerable.Repeat((byte)'p', 16).ToArray()));
        remote.Responses = (packet, index) =>
        {
            var actual = ClientRequest.Parser.ParseFrom(packet);
            if (index == 0)
                Assert.AreEqual(new ClientRequest { Token = ByteString.CopyFromUtf8(token) }, actual);
            else
                Assert.AreEqual(new ClientRequest { TokenAck = true }, actual);
            if (index == 0 && scenario == "invalid token")
                remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Close, CloseCode: 4101, CloseReason: "invalid token"));
            else if (index == 0 && scenario == "initial limit" || index == 1 && scenario == "ack limit")
                remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Close, CloseCode: 4008, CloseReason: $$"""{"retry_after": {{retry}}}"""));
            else if (index == 0)
                remote.Enqueue(new ClientResponse { Token = ByteString.CopyFromUtf8("new token") });
            else
            {
                remote.Enqueue(new ClientResponse
                {
                    E164PniAciTriples = ByteString.CopyFrom([.. number.ToBigEndianBytes(), .. pni.ToBinary().AsSpan(1), .. aci.ToBinary()]),
                    DebugPermitsUsed = 1,
                });
                remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Close));
            }
        };
        await using var client = new CdsiClient(await remote.ConnectAsync());
        var first = client.SendRequestAsync(new CdsiLookupRequest([], [], [], ByteString.CopyFromUtf8(token).Memory));
        if (scenario == "initial limit" || scenario == "invalid token")
        {
            var error = await Assert.ThrowsExactlyAsync<CdsiException>(() => first);
            if (scenario == "invalid token")
            {
                Assert.AreEqual((ushort)4101, error.CloseCode);
                Assert.AreEqual("The CDSI lookup token is invalid.", error.Message);
                Assert.IsNull(error.RetryAfterSeconds);
            }
            else
            {
                Assert.AreEqual((ushort)4008, error.CloseCode);
                Assert.AreEqual(retry, error.RetryAfterSeconds);
            }
            Assert.AreEqual(1, remote.RequestCount);
            return;
        }
        CollectionAssert.AreEqual("new token"u8.ToArray(), await first);
        if (scenario == "ack limit")
        {
            var error = await Assert.ThrowsExactlyAsync<CdsiException>(() => client.CollectAsync());
            Assert.AreEqual((ushort)4008, error.CloseCode);
            Assert.AreEqual(retry, error.RetryAfterSeconds);
        }
        else
        {
            var result = await client.CollectAsync();
            Assert.AreEqual(1, result.DebugPermitsUsed);
            Assert.AreEqual(new CdsiRecord(number, aci, pni), result.Records.Single());
        }
        Assert.AreEqual(2, remote.RequestCount);
    }

    /// <summary>Maps the original localhost HTTP 429 upgrade rejection to a CDSI retry of 100 seconds.</summary>
    [TestMethod]
    public async Task OriginalLookupUpgradeRateLimit()
    {
        using var fake = new LocalSignalWebSocket();
        string path = EnclaveEndpoint.CdsiPath(Convert.FromHexString(SignalEnvironment.Production.CdsiMeasurement));
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            Assert.StartsWith($"GET {path} HTTP/1.1", request);
            Assert.Contains("authorization: Basic dXNlcm5hbWU6cGFzc3dvcmQ=", request, StringComparison.OrdinalIgnoreCase);
            await ssl.WriteAsync("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 100\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), token);
        });
        var error = await Assert.ThrowsExactlyAsync<CdsiException>(() => CdsiClient.ConnectAsync(
            token => SignalNetwork.ConnectEnclaveAsync(new Uri(fake.Uri, path), [], new EnclaveAuth("username", "password"),
                new SignalNetworkOptions { Tls = fake.Trust, UseDnsOverHttps = false },
                _ => throw new AssertFailedException("HTTP rejection preceded attestation."), token), fake.Token));
        Assert.AreEqual(100ul, error.RetryAfterSeconds);
        Assert.IsNull(error.CloseCode);
        var cause = Assert.IsInstanceOfType<SignalUpgradeException>(error.InnerException);
        Assert.AreEqual(HttpStatusCode.TooManyRequests, cause.StatusCode);
        await server;
    }
}
