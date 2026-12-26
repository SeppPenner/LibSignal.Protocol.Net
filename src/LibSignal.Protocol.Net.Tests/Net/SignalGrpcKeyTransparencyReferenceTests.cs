// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/keytrans.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.KeyTrans;
using LibSignal.KeyTrans.Proto;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.KeyTrans;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Wire = LibSignal.Net.Grpc.KeyTransparencyService;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string KeyTransparencyPath = "/kt_query.KeyTransparencyQueryService/";
    private const string KeyTransparencyOverride = "grpc.KeyTransparencyQueryServiceSearchV2";
    private static readonly Aci TransparencyAci = new(Guid.Parse("90c979fd-eab4-4a08-b6da-69dedeab9b29"));
    private static readonly byte[] TransparencyKey = Convert.FromHexString("05cdcbb178067f0ddfd258bb21d006e0aa9c7ab132d9fb5e8b027de07d947f9d0c");
    private static readonly byte[] TransparencyHash = Convert.FromHexString("dc711808c2cf66d5e6a33ce41f27d69d942d2e1ff4db22d39b42d2eff8d09746");
    private static readonly KeyTransparencyPhone TransparencyPhone = new(E164.Parse("+18005550100"),
        Convert.FromHexString("108d84b71be307bdf101e380a1d7f2a2"));

    /// <summary>Checks all eight original exact anonymous search requests and their gRPC dispatch.</summary>
    [TestMethod]
    [DataRow(false, false, false)]
    [DataRow(false, false, true)]
    [DataRow(false, true, false)]
    [DataRow(false, true, true)]
    [DataRow(true, false, false)]
    [DataRow(true, false, true)]
    [DataRow(true, true, false)]
    [DataRow(true, true, true)]
    public async Task OriginalGrpcTransparencySearch(bool number, bool username, bool previous)
    {
        var (account, distinguished) = TransparencyFixture();
        using var remote = new Reply(KeyTransparencyPath + "SearchV2", ExpectedTransparencySearch(number, username, previous),
            new Wire.SearchResponseV2 { SearchResponse = new() }, expectAuthorization: false);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var response = await client.FetchSearchAsync(TransparencyAci, PublicKey.Deserialize(TransparencyKey), distinguished,
            number ? TransparencyPhone : null, RequestedTransparencyHash(username), previous ? account : null, CancellationToken.None);
        Assert.AreEqual(0, response.CalculateSize());
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks absence and presence of the original previous tree size and distinguished gRPC dispatch.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalGrpcTransparencyDistinguished(bool previous)
    {
        var (_, distinguished) = TransparencyFixture();
        var request = new Wire.DistinguishedRequest();
        if (previous)
            request.Last = 677;
        using var remote = new Reply(KeyTransparencyPath + "DistinguishedV2", request, new Wire.DistinguishedResponse(),
            expectAuthorization: false);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var reply = await client.FetchDistinguishedAsync(previous ? distinguished : null, CancellationToken.None);
        Assert.AreEqual(0, reply.CalculateSize());
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks all four original monitor request combinations and rejects absent stored mappings before dispatch.</summary>
    [TestMethod]
    [DataRow(false, false, false)]
    [DataRow(false, true, false)]
    [DataRow(true, false, false)]
    [DataRow(true, true, false)]
    [DataRow(true, false, true)]
    [DataRow(false, true, true)]
    public async Task OriginalGrpcTransparencyMonitor(bool number, bool username, bool mismatch)
    {
        var (account, distinguished) = TransparencyFixture();
        account = account with
        {
            Phone = number && !mismatch ? account.Phone : null,
            UsernameHash = username && !mismatch ? account.UsernameHash : null,
        };
        using var remote = new Reply(KeyTransparencyPath + "MonitorV2", ExpectedTransparencyMonitor(account),
            new Wire.MonitorResponseV2 { MonitorResponse = new() }, expectAuthorization: false);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var pending = client.FetchMonitorAsync(TransparencyAci, account, distinguished, number ? TransparencyPhone.Number : null,
            RequestedTransparencyHash(username), CancellationToken.None);
        if (mismatch)
        {
            var failure = await Assert.ThrowsExactlyAsync<ArgumentException>(() => pending);
            Assert.AreEqual("account", failure.ParamName);
            Assert.Contains("identifiers must match the stored account state", failure.Message);
        }
        else
        {
            Assert.AreEqual(0, (await pending).CalculateSize());
        }
        Assert.AreEqual(mismatch ? 0 : 1, remote.Calls);
    }

    /// <summary>Restores legacy monitoring records and binds all caller identifiers after authenticating the response.</summary>
    [TestMethod]
    public async Task MonitorRepairsAbsentStoredSearchKeys()
    {
        var (_, stored, _) = KeyTransparencyTests.Fixture();
        var now = DateTimeOffset.FromUnixTimeSeconds(1775843959);
        MonitorResponse signed = VerificationTests.SignedResponse(681, now, now);
        var baseline = new VerifiedTreeHead(signed.TreeHead.TreeHead, signed.Inclusion[0]);
        var expectedKeys = new[] { stored.Aci.SearchKey, stored.E164.SearchKey, stored.UsernameHash.SearchKey };
        foreach (var mapping in new[] { stored.Aci, stored.E164, stored.UsernameHash })
        {
            mapping.SearchKey = ByteString.Empty;
            // At the last leaf all monitor paths are empty. This fixture isolates storage metadata.
            mapping.Ptrs.Clear();
            mapping.Ptrs.Add(680, 1);
        }
        stored.LastTreeHead = baseline.ToStored(now);
        var account = KeyTransparencyAccount.FromStored(StoredAccountData.Parser.ParseFrom(stored.ToByteArray()));
        var monitor = new ChatMonitorResponse
        {
            TreeHead = signed.TreeHead, Aci = new MonitorProof(), E164 = new MonitorProof(), UsernameHash = new MonitorProof(),
            Inclusion = { signed.Inclusion },
        };
        var expected = new Wire.MonitorRequest
        {
            Aci = new Wire.AciMonitorRequest { Aci = ByteString.CopyFrom(Convert.FromHexString("90c979fdeab44a08b6da69dedeab9b29")),
                EntryPosition = 680, CommitmentIndex = stored.Aci.Index },
            E164 = new Wire.E164MonitorRequest { E164 = "+18005550100", EntryPosition = 680, CommitmentIndex = stored.E164.Index },
            UsernameHash = new Wire.UsernameHashMonitorRequest { UsernameHash = ByteString.CopyFrom(TransparencyHash),
                EntryPosition = 680, CommitmentIndex = stored.UsernameHash.Index },
            Consistency = new Wire.ConsistencyParameters { Last = 681, Distinguished = 681 },
        };
        using var remote = new Reply(KeyTransparencyPath + "MonitorV2", expected,
            new Wire.MonitorResponseV2 { MonitorResponse = Wire.MonitorResponse.Parser.ParseFrom(monitor.ToByteArray()) },
            expectAuthorization: false);
        using var grpc = remote.CreateClient();
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, VerificationTests.FixtureVerifier(),
            new Microsoft.Extensions.Time.Testing.FakeTimeProvider(now));
        var updated = await client.MonitorAsync(TransparencyAci, account, baseline,
            TransparencyPhone.Number, RequestedTransparencyHash(true));
        var saved = StoredAccountData.Parser.ParseFrom(updated.ToStored(now).ToByteArray());
        CollectionAssert.AreEqual(expectedKeys, new[] { saved.Aci.SearchKey, saved.E164.SearchKey, saved.UsernameHash.SearchKey });
        Assert.IsTrue(account.Aci.SearchKey.IsEmpty);
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the original permission, missing-oneof and deadline errors.</summary>
    [TestMethod]
    [DataRow("permission")]
    [DataRow("missing")]
    [DataRow("deadline")]
    [DataRow("proof")]
    public async Task OriginalGrpcTransparencySearchErrors(string outcome)
    {
        var (_, distinguished) = TransparencyFixture();
        var response = outcome switch
        {
            "permission" => new Wire.SearchResponseV2 { PermissionDenied = new() },
            "proof" => new Wire.SearchResponseV2 { SearchResponse = new() },
            _ => new Wire.SearchResponseV2(),
        };
        using var remote = new Reply(KeyTransparencyPath + "SearchV2", ExpectedTransparencySearch(false, false, false),
            response, expectAuthorization: false, grpcStatus: outcome == "deadline" ? 4 : 0);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var pending = client.SearchAsync(TransparencyAci, PublicKey.Deserialize(TransparencyKey), distinguished);
        switch (outcome)
        {
            case "permission":
                await AssertTransparencyFailure(pending, 403, "The key transparency service denied the search.");
                break;
            case "missing":
                await AssertTransparencyFailure(pending, 200, "Missing key transparency search response.");
                break;
            case "proof":
                await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() => pending);
                break;
            default:
                var timeout = await Assert.ThrowsExactlyAsync<SignalGrpcException>(() => pending);
                Assert.AreEqual(ChatFailureKind.Timeout, timeout.Kind);
                Assert.AreEqual(4, timeout.StatusCode);
                break;
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Separates gRPC monitor denials, absent response fields and invalid proofs.</summary>
    [TestMethod]
    [DataRow("permission")]
    [DataRow("missing")]
    [DataRow("proof")]
    public async Task GrpcTransparencyMonitorErrors(string outcome)
    {
        var (account, distinguished) = TransparencyFixture();
        account = account with { Phone = null, UsernameHash = null };
        var response = outcome switch
        {
            "permission" => new Wire.MonitorResponseV2 { PermissionDenied = new() },
            "proof" => new Wire.MonitorResponseV2 { MonitorResponse = new() },
            _ => new Wire.MonitorResponseV2(),
        };
        using var remote = new Reply(KeyTransparencyPath + "MonitorV2", ExpectedTransparencyMonitor(account), response,
            expectAuthorization: false);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var pending = client.MonitorAsync(TransparencyAci, account, distinguished);
        if (outcome == "permission")
            await AssertTransparencyFailure(pending, 403, "The key transparency service denied the monitor request.");
        else if (outcome == "missing")
            await AssertTransparencyFailure(pending, 200, "Missing key transparency monitor response.");
        else
            await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() => pending);
        Assert.AreEqual(1, remote.Calls);
    }

    private static async Task AssertTransparencyFailure(Task pending, int status, string message)
    {
        var failure = await Assert.ThrowsExactlyAsync<ChatResponseException>(() => pending);
        Assert.AreEqual(ChatFailureKind.Unexpected, failure.Kind);
        Assert.AreEqual(status, failure.Response.StatusCode);
        Assert.AreEqual(message, failure.Message);
    }

    /// <summary>Decodes the original search result into the verifier's protobuf without retaining wrapper or unknown fields.</summary>
    [TestMethod]
    public async Task OriginalGrpcTransparencySearchWire()
    {
        var (_, distinguished) = TransparencyFixture();
        Wire.SearchResponse expected = TransparencySearchResponse();
        using var remote = new Reply(KeyTransparencyPath + "SearchV2", ExpectedTransparencySearch(false, false, false),
            new Wire.SearchResponseV2 { SearchResponse = expected }, expectAuthorization: false);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var reply = await client.FetchSearchAsync(TransparencyAci, PublicKey.Deserialize(TransparencyKey), distinguished,
            null, null, null, CancellationToken.None);
        var proof = SearchResponse.Parser.WithDiscardUnknownFields(true).ParseFrom(reply.ToByteArray());
        Assert.AreEqual(111000UL, proof.TreeHead.TreeHead.TreeSize);
        Assert.HasCount(1, proof.TreeHead.FullAuditorTreeHeads);
        Assert.AreEqual(111u, proof.Aci.Search.Steps.Single().Prefix.Counter);
        Assert.AreEqual(222u, proof.E164.Search.Steps.Single().Prefix.Counter);
        Assert.AreEqual(333u, proof.UsernameHash.Search.Steps.Single().Prefix.Counter);
        CollectionAssert.AreEqual(expected.ToByteArray(), proof.ToByteArray());
    }

    /// <summary>Decodes the original distinguished proof and checks its nested opening and byte round trip.</summary>
    [TestMethod]
    public async Task OriginalGrpcTransparencyDistinguishedWire()
    {
        var expected = new Wire.DistinguishedResponse
        {
            TreeHead = TransparencyFullTreeHead(), Distinguished = TransparencySearchProof(111),
        };
        using var remote = new Reply(KeyTransparencyPath + "DistinguishedV2", new Wire.DistinguishedRequest(), expected,
            expectAuthorization: false);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var reply = await client.FetchDistinguishedAsync(null, CancellationToken.None);
        var proof = DistinguishedResponse.Parser.WithDiscardUnknownFields(true).ParseFrom(reply.ToByteArray());
        Assert.IsNotNull(proof.TreeHead);
        CollectionAssert.AreEqual(new byte[] { 31, 32 }, proof.Distinguished.Opening.ToByteArray());
        CollectionAssert.AreEqual(expected.ToByteArray(), proof.ToByteArray());
    }

    /// <summary>Decodes the original monitor proofs and checks their field placement and byte round trip.</summary>
    [TestMethod]
    public async Task OriginalGrpcTransparencyMonitorWire()
    {
        var (account, distinguished) = TransparencyFixture();
        var expected = new Wire.MonitorResponse
        {
            TreeHead = TransparencyFullTreeHead(), Aci = TransparencyMonitorProof(111),
            E164 = TransparencyMonitorProof(222), UsernameHash = TransparencyMonitorProof(333),
            Inclusion = { ByteString.CopyFrom([38]), ByteString.CopyFrom([39, 40]) },
        };
        using var remote = new Reply(KeyTransparencyPath + "MonitorV2", ExpectedTransparencyMonitor(account),
            new Wire.MonitorResponseV2 { MonitorResponse = expected }, expectAuthorization: false);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var reply = await client.FetchMonitorAsync(TransparencyAci, account, distinguished, TransparencyPhone.Number,
            RequestedTransparencyHash(true), CancellationToken.None);
        var proof = ChatMonitorResponse.Parser.WithDiscardUnknownFields(true).ParseFrom(reply.ToByteArray());
        Assert.IsNotNull(proof.TreeHead);
        Assert.AreEqual(111u, proof.Aci.Steps.Single().Prefix.Counter);
        Assert.AreEqual(222u, proof.E164.Steps.Single().Prefix.Counter);
        Assert.AreEqual(333u, proof.UsernameHash.Steps.Single().Prefix.Counter);
        CollectionAssert.AreEqual(new[] { ByteString.CopyFrom([38]), ByteString.CopyFrom([39, 40]) }, proof.Inclusion);
        CollectionAssert.AreEqual(expected.ToByteArray(), proof.ToByteArray());
    }

    /// <summary>Checks every combination of gzip offer and reply compression through the connection setting.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    [DataRow(true, false)]
    public async Task OriginalGrpcTransparencyCompression(bool offer, bool compressed)
    {
        var (_, distinguished) = TransparencyFixture();
        var inner = TransparencySearchResponse();
        using var remote = new Reply(KeyTransparencyPath + "SearchV2", ExpectedTransparencySearch(false, false, false),
            new Wire.SearchResponseV2 { SearchResponse = inner }, expectAuthorization: false, expectGzip: offer, gzip: compressed);
        using var grpc = remote.CreateClient(authenticated: true);
        await using var chat = OpenTransparencyConnection(grpc, offer);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var pending = client.FetchSearchAsync(TransparencyAci, PublicKey.Deserialize(TransparencyKey), distinguished,
            null, null, null, CancellationToken.None);
        if (!offer && compressed)
        {
            var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(() => pending);
            Assert.AreEqual(ChatFailureKind.Transport, error.Kind);
            Assert.AreEqual(12, error.StatusCode);
            Assert.Contains("Unimplemented", error.Message);
        }
        else
        {
            CollectionAssert.AreEqual(inner.ToByteArray(), (await pending).ToByteArray());
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the legacy distinguished response when the shared override selects WebSocket.</summary>
    [TestMethod]
    public async Task OriginalWsTransparencyDistinguished()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var (_, distinguished) = TransparencyFixture();
        using var remote = new Reply(KeyTransparencyPath + "DistinguishedV2", new Wire.DistinguishedRequest(),
            new Wire.DistinguishedResponse(), expectAuthorization: false);
        using var grpc = remote.CreateClient();
        var socket = new ChatInterfaceReferenceTests.ChatTransport();
        await using var chat = new ChatConnection(socket, _ => throw new AssertFailedException("Unexpected chat reconnect."),
            new SignalNetworkOptions(), grpc, new Dictionary<string, string> { [KeyTransparencyOverride] = "ws" });
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency);
        var pending = client.FetchDistinguishedAsync(distinguished, limit.Token);
        var incoming = (await socket.TakeOutgoingAsync(limit.Token)).Request;
        Assert.AreEqual("GET", incoming.Verb);
        Assert.AreEqual("/v1/key-transparency/distinguished?lastTreeHeadSize=677", incoming.Path);
        Assert.IsFalse(incoming.HasBody);
        CollectionAssert.AreEquivalent(new[] { "content-type: application/json", "accept: application/json" }, incoming.Headers);
        socket.Inject(new LibSignal.Net.Proto.Chat.WebSocketMessage
        {
            Type = LibSignal.Net.Proto.Chat.WebSocketMessage.Types.Type.Response,
            Response = new LibSignal.Net.Proto.Chat.WebSocketResponseMessage
            {
                Id = incoming.Id, Status = 200, Headers = { "content-type: application/json", "accept: application/json" },
                Body = ByteString.CopyFromUtf8("""{"serializedResponse":""}"""),
            },
        });
        Assert.AreEqual(0, (await pending).CalculateSize());
        Assert.AreEqual(0, remote.Calls);
    }

    private static ChatConnection OpenTransparencyConnection(SignalGrpcClient grpc, bool offerGzip = false)
    {
        var options = new Dictionary<string, string> { [KeyTransparencyOverride] = "grpc" };
        if (offerGzip)
            options.Add("offerCompressionForKeyTransparency", "");
        return new ChatConnection(new ChatInterfaceReferenceTests.ChatTransport(),
            _ => throw new AssertFailedException("Unexpected chat reconnect."), new SignalNetworkOptions(), grpc, options);
    }

    private static (KeyTransparencyAccount Account, VerifiedTreeHead Distinguished) TransparencyFixture()
    {
        var (_, stored, distinguished) = KeyTransparencyTests.Fixture();
        return (KeyTransparencyAccount.FromStored(stored), distinguished);
    }

    private static ReadOnlyMemory<byte>? RequestedTransparencyHash(bool wanted) =>
        wanted ? TransparencyHash.AsMemory() : (ReadOnlyMemory<byte>?)null;

    private static Wire.SearchRequest ExpectedTransparencySearch(bool number, bool username, bool previous)
    {
        var request = new Wire.SearchRequest
        {
            Aci = ByteString.CopyFrom(TransparencyAci.ToBinary()), AciIdentityKey = ByteString.CopyFrom(TransparencyKey),
            Consistency = new Wire.ConsistencyParameters { Distinguished = 677 },
        };
        if (number)
            request.E164SearchRequest = new Wire.E164SearchRequest
            {
                E164 = "+18005550100", UnidentifiedAccessKey = ByteString.CopyFrom(TransparencyPhone.AccessKey.Span),
            };
        if (username)
            request.UsernameHash = ByteString.CopyFrom(TransparencyHash);
        if (previous)
            request.Consistency.Last = 681;
        return request;
    }

    private static Wire.MonitorRequest ExpectedTransparencyMonitor(KeyTransparencyAccount account)
    {
        var request = new Wire.MonitorRequest
        {
            Aci = new Wire.AciMonitorRequest
            {
                Aci = ByteString.CopyFrom(TransparencyAci.ToBinary()), EntryPosition = account.Aci.Pointers.Keys.Max(),
                CommitmentIndex = account.Aci.Index,
            },
            Consistency = new Wire.ConsistencyParameters { Distinguished = 677, Last = 681 },
        };
        if (account.Phone is { } phone)
            request.E164 = new Wire.E164MonitorRequest
            {
                E164 = "+18005550100", EntryPosition = phone.Pointers.Keys.Max(), CommitmentIndex = phone.Index,
            };
        if (account.UsernameHash is { } username)
            request.UsernameHash = new Wire.UsernameHashMonitorRequest
            {
                UsernameHash = ByteString.CopyFrom(TransparencyHash), EntryPosition = username.Pointers.Keys.Max(), CommitmentIndex = username.Index,
            };
        return request;
    }

    private static Wire.FullTreeHead TransparencyFullTreeHead() => new()
    {
        TreeHead = new Wire.TreeHead
        {
            TreeSize = 111000, Timestamp = 1234567890, Signatures =
            {
                new Wire.Signature { AuditorPublicKey = ByteString.CopyFrom([1, 2, 3]), Signature_ = ByteString.CopyFrom([4, 5, 6]) },
            },
        },
        Last = { ByteString.CopyFrom([7, 8]), ByteString.CopyFrom([9]) },
        Distinguished = { ByteString.CopyFrom([10, 11]) },
        FullAuditorTreeHeads =
        {
            new Wire.FullAuditorTreeHead
            {
                TreeHead = new Wire.AuditorTreeHead { TreeSize = 222000, Timestamp = 987654321, Signature = ByteString.CopyFrom([12, 13]) },
                RootValue = ByteString.CopyFrom([14, 15]), Consistency = { ByteString.CopyFrom([16]), ByteString.CopyFrom([17, 18]) },
                PublicKey = ByteString.CopyFrom([19, 20]),
            },
        },
    };

    private static Wire.SearchResponse TransparencySearchResponse() => new()
    {
        TreeHead = TransparencyFullTreeHead(), Aci = TransparencySearchProof(111),
        E164 = TransparencySearchProof(222), UsernameHash = TransparencySearchProof(333),
    };

    private static Wire.CondensedTreeSearchResponse TransparencySearchProof(uint tag) => new()
    {
        VrfProof = ByteString.CopyFrom([21, 22]),
        Search = new Wire.SearchProof
        {
            Pos = tag,
            Steps =
            {
                new Wire.ProofStep
                {
                    Prefix = new Wire.PrefixSearchResult { Counter = tag, Proof = { ByteString.CopyFrom([23]), ByteString.CopyFrom([24, 25]) } },
                    Commitment = ByteString.CopyFrom([26, 27]),
                },
            },
            Inclusion = { ByteString.CopyFrom([28]), ByteString.CopyFrom([29, 30]) },
        },
        Opening = ByteString.CopyFrom([31, 32]), Value = new Wire.UpdateValue { Value = ByteString.CopyFrom([33, 34]) },
    };

    private static Wire.MonitorProof TransparencyMonitorProof(uint tag) => new()
    {
        Steps =
        {
            new Wire.ProofStep
            {
                Prefix = new Wire.PrefixSearchResult { Counter = tag, Proof = { ByteString.CopyFrom([35, 36]) } },
                Commitment = ByteString.CopyFrom([37]),
            },
        },
    };
}
