// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/call_links/create_credential.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>Private client state for requesting authorization to create a call link.</summary>
public sealed class CreateCallLinkCredentialRequestContext
{
    private readonly BlindingKeyPair key;

    private CreateCallLinkCredentialRequestContext(BlindedPoint room, BlindingKeyPair key)
    {
        this.key = key;
        Request = new(room, key.PublicKey);
    }

    /// <summary>The blinded request for the issuing server.</summary>
    public CreateCallLinkCredentialRequest Request { get; }

    /// <summary>Blinds a call room identifier using 32 bytes of randomness.</summary>
    public static CreateCallLinkCredentialRequestContext Create(ReadOnlySpan<byte> roomId, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("20230413_Signal_CreateCallLinkCredentialRequest"u8, randomness);
        var key = BlindingKeyPair.Generate(sho);
        var (room, _) = key.Blind(CreateCallLinkCredentialRequest.RoomPoint(roomId), sho);
        return new(room, key);
    }

    /// <summary>Authenticates and opens the credential for a day within one UTC day of the current time.</summary>
    public CreateCallLinkCredential Receive(CreateCallLinkCredentialResponse response, Aci aci, GenericServerPublicParams server,
        ulong currentTime)
    {
        ulong issuedDay = response.Timestamp / CredentialTime.SecondsPerDay;
        ulong today = currentTime / CredentialTime.SecondsPerDay;
        ulong difference = issuedDay > today ? issuedDay - today : today - issuedDay;
        if (response.Version != server.Version || !CredentialTime.IsDayAligned(response.Timestamp) || difference > 1)
            throw new CryptographicException("Unexpected call link creation credential version or timestamp.");

        var credential = Request.Builder(aci, response.Timestamp).Receive(server.Key, key, response.Proof);
        return new(response.Version, response.Timestamp, credential);
    }

    /// <summary>Serializes the private request context in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Request.Room.Write(writer);
        writer.Write(key.PrivateKey);
    });

    /// <summary>Deserializes a call link creation request context.</summary>
    public static CreateCallLinkCredentialRequestContext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new CreateCallLinkCredentialRequestContext(BlindedPoint.Read(ref reader), new(reader.Scalar()));
        reader.Finish();
        return result;
    }
}

/// <summary>A request for a credential authorizing creation of a call link.</summary>
public sealed class CreateCallLinkCredentialRequest
{
    internal static ReadOnlySpan<byte> Label => "20230413_Signal_CreateCallLinkCredential"u8;

    internal CreateCallLinkCredentialRequest(BlindedPoint room, RistrettoPoint publicKey) =>
        (Room, PublicKey) = (room, publicKey);

    internal BlindedPoint Room { get; }
    internal RistrettoPoint PublicKey { get; }

    /// <summary>Issues a credential for an account and issuance day, using 32 bytes of fresh randomness.</summary>
    public CreateCallLinkCredentialResponse Issue(Aci aci, ulong timestamp, GenericServerSecretParams server,
        ReadOnlySpan<byte> randomness) =>
        new(server.Version, timestamp, Builder(aci, timestamp).Issue(server.Key, PublicKey, randomness));

    internal BlindedIssuanceProofBuilder Builder(Aci aci, ulong timestamp)
    {
        using var builder = new IssuanceProofBuilder(Label);
        return builder.AddPublicAttribute(timestamp).AddAttribute(Uid.FromServiceId(aci.ToServiceId()).Points)
            .WithBlindedAttributes(Room);
    }

    internal static RistrettoPoint RoomPoint(ReadOnlySpan<byte> roomId)
    {
        using var sho = ZkGroupSho.Create("20230413_Signal_CallLinkRoomId"u8, roomId);
        return sho.GetPoint();
    }

    /// <summary>Serializes the request in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Room.Write(writer);
        writer.Write(PublicKey);
    });

    /// <summary>Deserializes a call link creation credential request.</summary>
    public static CreateCallLinkCredentialRequest Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new CreateCallLinkCredentialRequest(BlindedPoint.Read(ref reader), reader.Point());
        reader.Finish();
        return result;
    }
}

/// <summary>A blinded call link creation credential response.</summary>
public sealed class CreateCallLinkCredentialResponse
{
    internal CreateCallLinkCredentialResponse(byte version, ulong timestamp, BlindedIssuanceProof proof) =>
        (Version, Timestamp, Proof) = (version, timestamp, proof);

    internal byte Version { get; }
    internal ulong Timestamp { get; }
    internal BlindedIssuanceProof Proof { get; }

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(Version);
        writer.Write(Timestamp);
        Proof.Write(writer);
    });

    /// <summary>Deserializes a call link creation credential response.</summary>
    public static CreateCallLinkCredentialResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = new CreateCallLinkCredentialResponse(CallLinkCredentialVersion.Read(ref reader),
            reader.UInt64(), BlindedIssuanceProof.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>A credential authorizing creation of a call link.</summary>
public sealed class CreateCallLinkCredential
{
    private readonly byte version;
    private readonly ulong timestamp;
    private readonly Credential credential;

    internal CreateCallLinkCredential(byte version, ulong timestamp, Credential credential) =>
        (this.version, this.timestamp, this.credential) = (version, timestamp, credential);

    /// <summary>Creates a presentation for the room and account using 32 bytes of fresh randomness.</summary>
    public CreateCallLinkCredentialPresentation Present(ReadOnlySpan<byte> roomId, Aci aci, GenericServerPublicParams server,
        CallLinkSecretParams link, ReadOnlySpan<byte> randomness)
    {
        if (version != server.Version)
            throw new ArgumentException("The server parameter version differs from the credential version.", nameof(server));

        var uid = Uid.FromServiceId(aci.ToServiceId()).Points;
        var proof = new PresentationProofBuilder().AddAttribute(uid, link.Key).AddRevealedAttribute()
            .Present(server.Key, credential, randomness, server.Mode);
        return new(version, link.Key.Encrypt(uid), timestamp, proof);
    }

    /// <summary>Serializes the credential for local storage.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(version);
        writer.Write(timestamp);
        credential.Write(writer);
    });

    /// <summary>Deserializes a stored call link creation credential.</summary>
    public static CreateCallLinkCredential Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = new CreateCallLinkCredential(CallLinkCredentialVersion.Read(ref reader), reader.UInt64(), Credential.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>A presentation authorizing creation of a particular call link.</summary>
public sealed class CreateCallLinkCredentialPresentation
{
    private readonly byte version;
    private readonly ulong timestamp;
    private readonly PresentationProof proof;

    internal CreateCallLinkCredentialPresentation(byte version, AttributePoints userId, ulong timestamp, PresentationProof proof) =>
        (this.version, UserId, this.timestamp, this.proof) = (version, new UuidCiphertext(userId), timestamp, proof);

    /// <summary>The account identifier encrypted to the call link.</summary>
    public UuidCiphertext UserId { get; }

    /// <summary>Verifies the presentation for the room and the credential's 30-hour lifetime.</summary>
    public bool Verify(ReadOnlySpan<byte> roomId, GenericServerSecretParams server, CallLinkPublicParams link, ulong currentTime)
    {
        const ulong lifetime = 30 * 60 * 60;
        if (version != server.Version || timestamp > ulong.MaxValue - lifetime ||
            currentTime < timestamp || currentTime >= timestamp + lifetime)
            return false;

        using var verifier = new PresentationProofVerifier(CreateCallLinkCredentialRequest.Label);
        return verifier.AddPublicAttribute(timestamp).AddAttribute(UserId.Points, link.Key)
            .AddRevealedAttribute(CreateCallLinkCredentialRequest.RoomPoint(roomId)).Verify(server.Key, proof);
    }

    /// <summary>Verifies the presentation with legacy or standard parameters according to its version.</summary>
    public bool VerifyAgainstAppropriateParams(ReadOnlySpan<byte> roomId, GenericServerSecretParams legacy,
        GenericServerSecretParams standard, CallLinkPublicParams link, ulong currentTime) =>
        Verify(roomId, CallLinkCredentialVersion.Select(version, legacy, standard), link, currentTime);

    /// <summary>Serializes the presentation in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(version);
        UserId.Points.Write(writer);
        writer.Write(timestamp);
        proof.Write(writer);
    });

    /// <summary>Deserializes a call link creation credential presentation.</summary>
    public static CreateCallLinkCredentialPresentation Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = new CreateCallLinkCredentialPresentation(CallLinkCredentialVersion.Read(ref reader),
            AttributePoints.Read(ref reader), reader.UInt64(), PresentationProof.Read(ref reader));
        reader.Finish();
        return result;
    }
}
