// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/provisioning.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Net;
using LibSignal.Provisioning;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Rpc = LibSignal.Net.Grpc.Provisioning;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalProvisioningSessionTests
{
    // These are the ChaCha20Rng byte streams from seeds zero and one in the Rust session cases.
    private static readonly byte[] SecondaryFixtureBytes = Convert.FromHexString(
        "b2f7f581d6de3c06a822fd6e7e8265fbc00f8401696a5bdc34f5a6d2ff3f922f58a28c18576b71e5" +
        "e61c32867855a03cd0a8c91e731f9a1c00a6c0870d9d2e40e4dc580e2f621a7ffa4541a7dffa5cc" +
        "5a3c78dacf4a7c74364b12384f8d6ca16");
    private static readonly byte[] PrimaryFixtureBytes = Convert.FromHexString(
        "9a3744504560639ec670b7a17d492b273e077b0a96bef58ba7760779e544546e000efec87c5749ec" +
        "1157912e0e171f60de9e5341348819a2de99f140c59a424c79b11434a5fdc770b93606144264009e");
    internal static readonly ByteString ReferenceAddress = ByteString.CopyFrom(Enumerable.Repeat((byte)0xaa, 16).ToArray());

    /// <summary>Validates each reference provisioning event sequence through the shared state machine.</summary>
    [TestMethod]
    [DataRow("normal", 2, null)]
    [DataRow("envelope first", 0, "Received a provisioning envelope before the address.")]
    [DataRow("two addresses", 1, "Received a second provisioning address.")]
    [DataRow("two envelopes", 2, "Received a second provisioning envelope.")]
    [DataRow("late address", 2, "Received a second provisioning address.")]
    [DataRow("short address", 0, "Malformed provisioning address (15 bytes).")]
    [DataRow("long address", 0, "Malformed provisioning address (17 bytes).")]
    [DataRow("empty", 0, "The provisioning session event has no contents.")]
    public void OriginalProvisioningSequence(string scenario, int accepted, string? failure)
    {
        Rpc.ProvisioningSessionEvent address = new() { Address = ReferenceAddress };
        Rpc.ProvisioningSessionEvent envelope = new() { Message = ByteString.CopyFromUtf8("envelope") };
        Rpc.ProvisioningSessionEvent[] events = scenario switch
        {
            "normal" => [address, envelope],
            "envelope first" => [envelope],
            "two addresses" => [address, address.Clone()],
            "two envelopes" => [address, new() { Message = ByteString.CopyFromUtf8("first") }, new() { Message = ByteString.CopyFromUtf8("second") }],
            "late address" => [address, envelope, address.Clone()],
            "short address" => [new() { Address = ByteString.CopyFrom(ReferenceAddress.Span[1..]) }],
            "long address" => [new() { Address = ByteString.CopyFrom([.. ReferenceAddress.Span, 0xaa]) }],
            _ => [new()],
        };
        var sequence = new SignalProvisioningSession.EventSequence();
        for (int i = 0; i < accepted; i++)
            Assert.AreEqual(events[i], sequence.Accept(events[i]));
        if (failure is not null)
        {
            var error = Assert.ThrowsExactly<InvalidDataException>(() => sequence.Accept(events[accepted]));
            Assert.AreEqual(failure, error.Message);
        }
    }

    /// <summary>Reads the same address, hash and preshared secret twice with one stream request.</summary>
    [TestMethod]
    public async Task OriginalProvisioningQrCode()
    {
        using var secondary = ReferenceSecondary();
        byte[] expectedHash = secondary.GetPublicKeyHash();
        byte[] expectedPsk = secondary.GetPresharedKey();
        using var server = new ProvisioningHandler(new Rpc.ProvisioningSessionEvent { Address = ReferenceAddress },
            closeImmediately: true, expectedKey: ByteString.CopyFrom(secondary.GetPublicKey()));
        using var client = server.CreateClient();
        await using var session = new SignalProvisioningSession(client, secondary, CancellationToken.None);
        for (int i = 0; i < 2; i++)
        {
            var qr = await session.GetQrCodeAsync();
            Assert.AreEqual(ReferenceAddress, qr.Address);
            CollectionAssert.AreEqual(expectedHash, qr.PublicKeyHash);
            CollectionAssert.AreEqual(expectedPsk, qr.PresharedKey);
        }
        Assert.AreEqual(1, server.Calls);
    }

    /// <summary>Requires QR data to be consumed before waiting for a provisioning message.</summary>
    [TestMethod]
    public async Task OriginalProvisioningReceiveBeforeQr()
    {
        using var secondary = ReferenceSecondary();
        using var server = new ProvisioningHandler(new Rpc.ProvisioningSessionEvent { Address = ReferenceAddress });
        using var client = server.CreateClient();
        await using var session = new SignalProvisioningSession(client, secondary, CancellationToken.None);
        var error = await Assert.ThrowsExactlyAsync<InvalidOperationException>(session.ReceiveAsync);
        Assert.AreEqual("Obtain the provisioning QR-code values before receiving the envelope.", error.Message);
        Assert.AreEqual(0, server.Calls);
    }

    /// <summary>Preserves the address and the original unavailable status on the raw session stream.</summary>
    [TestMethod]
    public async Task OriginalProvisioningStreamDisconnect()
    {
        byte[] key = Enumerable.Repeat((byte)0x5a, ProvisioningCipherV2.PublicKeySize).ToArray();
        using var server = new ProvisioningHandler(new Rpc.ProvisioningSessionEvent { Address = ReferenceAddress },
            closeImmediately: true, status: 14, expectedKey: ByteString.CopyFrom(key));
        using var client = server.CreateClient();
        await using var stream = client.OpenProvisioningSessionAsync(new Rpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom(key) })
            .GetAsyncEnumerator();
        Assert.IsTrue(await stream.MoveNextAsync());
        Assert.AreEqual(ReferenceAddress, stream.Current.Address);
        var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(() => stream.MoveNextAsync().AsTask());
        Assert.AreEqual(14, error.StatusCode);
        Assert.AreEqual(ChatFailureKind.Closed, error.Kind);
    }

    /// <summary>Preserves stream timeout and disconnection before and after the address.</summary>
    [TestMethod]
    [DataRow(4, false, ChatFailureKind.Timeout)]
    [DataRow(14, true, ChatFailureKind.Closed)]
    public async Task OriginalProvisioningStreamFailures(int status, bool afterAddress, ChatFailureKind expected)
    {
        using var secondary = ReferenceSecondary();
        using var server = new ProvisioningHandler(afterAddress ? new Rpc.ProvisioningSessionEvent { Address = ReferenceAddress } : null,
            closeImmediately: true, status: status, expectedKey: ByteString.CopyFrom(secondary.GetPublicKey()));
        using var client = server.CreateClient();
        await using var session = new SignalProvisioningSession(client, secondary, CancellationToken.None);
        if (afterAddress)
            Assert.AreEqual(ReferenceAddress, (await session.GetQrCodeAsync()).Address);
        Func<Task> read = afterAddress ? session.ReceiveAsync : session.GetQrCodeAsync;
        var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(read);
        Assert.AreEqual(status, error.StatusCode);
        Assert.AreEqual(expected, error.Kind);
    }

    /// <summary>Checks each original provisioning run using its deterministic secondary and primary secrets.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("expired after address")]
    [DataRow("expired before address")]
    [DataRow("closed before address")]
    [DataRow("malformed envelope")]
    [DataRow("wrong type")]
    [DataRow("closed before envelope")]
    [DataRow("envelope before address")]
    [DataRow("envelope then address")]
    [DataRow("second address")]
    [DataRow("second envelope after success")]
    [DataRow("address after success")]
    public async Task OriginalProvisioningSession(string scenario)
    {
        using var secondary = ReferenceSecondary();
        byte[] publicKey = secondary.GetPublicKey();
        byte[] expectedHash = secondary.GetPublicKeyHash();
        byte[] psk = secondary.GetPresharedKey();
        byte[] message = "provision message"u8.ToArray();
        var encrypted = ProvisioningCipherV2.Encrypt(publicKey, psk, message,
            scenario == "wrong type" ? ProvisioningType.Rereg : ProvisioningType.Link, PrimaryFixtureBytes);
        var address = new Rpc.ProvisioningSessionEvent { Address = ReferenceAddress };
        var envelope = new Rpc.ProvisioningSessionEvent
        {
            Message = scenario == "malformed envelope" ? ByteString.CopyFromUtf8("not an envelope") : ByteString.CopyFrom(encrypted.Envelope),
        };
        var first = scenario switch
        {
            "expired before address" or "closed before address" => null,
            "envelope before address" or "envelope then address" => envelope,
            _ => address,
        };
        bool expired = scenario is "expired before address" or "expired after address";
        bool earlyEnvelope = scenario is "envelope before address" or "envelope then address";
        Rpc.ProvisioningSessionEvent[] rest = scenario switch
        {
            "expired before address" or "closed before address" or "expired after address" or "closed before envelope" or "envelope before address" => [],
            "envelope then address" or "second address" => [address],
            "second envelope after success" => [envelope, envelope.Clone()],
            "address after success" => [envelope, address],
            _ => [envelope],
        };
        using var server = new ProvisioningHandler(first, closeImmediately: rest.Length == 0,
            closureDetails: expired ? EncodeClosureDetails(1) : null, expectedKey: ByteString.CopyFrom(publicKey));
        using var client = server.CreateClient();
        await using var session = new SignalProvisioningSession(client, secondary, CancellationToken.None);
        Task<ProvisioningQrCode> readQr = session.GetQrCodeAsync();
        if (rest.Length > 0)
        {
            foreach (var item in rest)
                await server.SendAsync(item);
            await server.CompleteAsync();
        }
        if (first is null)
        {
            if (expired)
            {
                var error = await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningReceiveError>>(() => readQr);
                Assert.AreEqual(ProvisioningReceiveError.SessionExpired, error.Error);
            }
            else
            {
                var error = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => readQr);
                Assert.AreEqual("The provisioning session closed before sending an address.", error.Message);
            }
            return;
        }
        if (earlyEnvelope)
        {
            var error = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => readQr);
            Assert.AreEqual("Received a provisioning envelope before the address.", error.Message);
            return;
        }

        var qr = await readQr;
        Assert.AreEqual(ReferenceAddress, qr.Address);
        CollectionAssert.AreEqual(expectedHash, qr.PublicKeyHash);
        CollectionAssert.AreEqual(psk, qr.PresharedKey);
        switch (scenario)
        {
            case "expired after address":
            case "malformed envelope":
            case "wrong type":
                var error = await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningReceiveError>>(session.ReceiveAsync);
                Assert.AreEqual(expired ? ProvisioningReceiveError.SessionExpired : ProvisioningReceiveError.InvalidEnvelope, error.Error);
                break;
            case "closed before envelope":
            case "second address":
                var invalid = await Assert.ThrowsExactlyAsync<InvalidDataException>(session.ReceiveAsync);
                Assert.AreEqual(scenario == "second address" ? "Received a second provisioning address." :
                    "The provisioning session closed before sending an envelope.", invalid.Message);
                break;
            default:
                var received = await session.ReceiveAsync();
                CollectionAssert.AreEqual(message, received.Message);
                CollectionAssert.AreEqual(encrypted.ProvisionTimeSecret, received.ProvisionTimeSecret);
                CollectionAssert.AreEqual(encrypted.SecondaryUid, received.SecondaryUid);
                break;
        }
        Assert.AreEqual(1, server.Calls);
    }

    internal static ProvisioningCipherV2 ReferenceSecondary() =>
        new(SecondaryFixtureBytes.AsSpan(0, 64), SecondaryFixtureBytes.AsSpan(64), ProvisioningType.Link);
}

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Fetches the original public key and checks every malformed, missing or mismatched response.</summary>
    [TestMethod]
    [DataRow("success", null, null)]
    [DataRow("not found", ProvisioningPeerError.AddressNotFound, null)]
    [DataRow("hash mismatch", ProvisioningPeerError.PublicKeyMismatch, null)]
    [DataRow("short", null, "Malformed provisioning public key (1664 bytes).")]
    [DataRow("long", null, "Malformed provisioning public key (1666 bytes).")]
    [DataRow("missing", null, "Missing provisioning public key response.")]
    public async Task OriginalProvisioningPublicKey(string scenario, ProvisioningPeerError? rejection, string? failure)
    {
        using var secondary = SignalProvisioningSessionTests.ReferenceSecondary();
        byte[] key = secondary.GetPublicKey();
        byte[] hash = secondary.GetPublicKeyHash();
        if (scenario == "hash mismatch")
            hash[0] ^= 1;
        var response = scenario switch
        {
            "not found" => new Rpc.GetProvisioningPublicKeyResponse { NotFound = new() },
            "missing" => new Rpc.GetProvisioningPublicKeyResponse(),
            "short" => new Rpc.GetProvisioningPublicKeyResponse { PublicKey = ByteString.CopyFrom(key.AsSpan(1)) },
            "long" => new Rpc.GetProvisioningPublicKeyResponse { PublicKey = ByteString.CopyFrom([.. key, 0x5a]) },
            _ => new Rpc.GetProvisioningPublicKeyResponse { PublicKey = ByteString.CopyFrom(key) },
        };
        var request = new Rpc.GetProvisioningPublicKeyRequest { Address = SignalProvisioningSessionTests.ReferenceAddress };
        using var fake = new Reply("/org.signal.chat.provisioning.Provisioning/GetProvisioningPublicKey", request, response, expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        Task<ByteString> Fetch() => client.GetProvisioningPublicKeyAsync(request.Address.Memory, hash);
        if (rejection is { } rejected)
            Assert.AreEqual(rejected, (await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningPeerError>>(Fetch)).Error);
        else if (failure is not null)
            Assert.AreEqual(failure, (await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch)).Message);
        else
            CollectionAssert.AreEqual(key, (await Fetch()).ToByteArray());
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks the four reference send responses and validates the limit before using the transport.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("maximum")]
    [DataRow("not found")]
    [DataRow("missing")]
    [DataRow("oversized")]
    public async Task OriginalSendProvisioningMessage(string scenario)
    {
        const int maximum = 96 * 1024;
        byte[] envelope = scenario switch
        {
            "maximum" => Enumerable.Repeat((byte)0x42, maximum).ToArray(),
            "oversized" => Enumerable.Repeat((byte)0x42, maximum + 1).ToArray(),
            _ => "envelope"u8.ToArray(),
        };
        var request = new Rpc.SendProvisioningMessageRequest
        {
            Address = SignalProvisioningSessionTests.ReferenceAddress, Message = ByteString.CopyFrom(envelope),
        };
        var response = scenario switch
        {
            "missing" => new Rpc.SendProvisioningMessageResponse(),
            "not found" => new Rpc.SendProvisioningMessageResponse { NotFound = new() },
            _ => new Rpc.SendProvisioningMessageResponse { Success = new Empty() },
        };
        using var fake = new Reply("/org.signal.chat.provisioning.Provisioning/SendProvisioningMessage", request, response, expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        Task Send() => client.SendProvisioningMessageAsync(request.Address.Memory, envelope);
        switch (scenario)
        {
            case "not found":
                Assert.AreEqual(ProvisioningPeerError.AddressNotFound,
                    (await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningPeerError>>(Send)).Error);
                break;
            case "missing":
                Assert.AreEqual("Missing send provisioning message response.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(Send)).Message);
                break;
            case "oversized":
                var error = await Assert.ThrowsExactlyAsync<ArgumentOutOfRangeException>(Send);
                Assert.AreEqual("envelope", error.ParamName);
                Assert.AreEqual(maximum + 1, error.ActualValue);
                Assert.AreEqual(0, fake.Calls);
                return;
            default:
                await Send();
                break;
        }
        Assert.AreEqual(1, fake.Calls);
    }
}
