// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/avatars/avatar_upload_credential.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

internal static class AvatarCommitment
{
    internal static ReadOnlySpan<byte> CredentialLabel => "20260329_Signal_AvatarUploadCredential"u8;
    internal static ReadOnlySpan<byte> RequestProofLabel => "20260329_Signal_AvatarUploadCredential_CmWellFormednessProof"u8;
    internal static readonly Statement Statement = MakeStatement();
    private static readonly RistrettoPoint[] Generators = GeneratePoints();

    internal static RistrettoPoint PublicOffset(Aci aci, ulong rotationId)
    {
        Span<byte> bytes = stackalloc byte[32];
        bytes.Clear();
        aci.Uuid.TryWriteBytes(bytes, bigEndian: true, out _);
        return RistrettoPoint.MultiscalarMultiply([Scalar.FromBytesModOrder(bytes), Scalar.FromUInt64(rotationId)],
            Generators.AsSpan(0, 2));
    }

    internal static RistrettoPoint PrivateOffset(ZkCredentialKeyPair key) =>
        RistrettoPoint.MultiscalarMultiply([key.First, key.Second], Generators.AsSpan(2, 2));

    internal static Dictionary<string, RistrettoPoint> Points(BlindedPoint blinded, RistrettoPoint publicOffset,
        RistrettoPoint blindingKey, ZkCredentialPublicKey accountKey) => new()
    {
        ["Y"] = blindingKey, ["H3"] = Generators[2], ["H4"] = Generators[3],
        ["G_a1"] = ZkCredentialKeyPair.Domain.FirstGenerator, ["G_a2"] = ZkCredentialKeyPair.Domain.SecondGenerator,
        ["D1"] = blinded.First, ["D2_adj"] = blinded.Second - publicOffset, ["ZkCredKeyPub"] = accountKey.Point,
    };

    internal static BlindedIssuanceProofBuilder Builder(ulong redemptionTime, BlindedPoint blinded)
    {
        using var builder = new IssuanceProofBuilder(CredentialLabel);
        return builder.AddPublicAttribute(redemptionTime).WithBlindedAttributes(blinded);
    }

    private static RistrettoPoint[] GeneratePoints()
    {
        using var sho = new ShoHmacSha256("20260602_Signal_AvatarUploadCredential_CommitmentParams"u8);
        return [sho.GetPoint(), sho.GetPoint(), sho.GetPoint(), sho.GetPoint()];
    }

    private static Statement MakeStatement()
    {
        var statement = new Statement();
        statement.Add("D1", ("r", "G"));
        statement.Add("D2_adj", ("r", "Y"), ("a1", "H3"), ("a2", "H4"));
        statement.Add("ZkCredKeyPub", ("a1", "G_a1"), ("a2", "G_a2"));
        return statement;
    }
}

/// <summary>Private client state needed to open an avatar upload credential.</summary>
public sealed class AvatarUploadCredentialRequestContext
{
    private readonly BlindingKeyPair blindingKey;
    private readonly RistrettoPoint commitment;

    private AvatarUploadCredentialRequestContext(BlindedPoint blinded, BlindingKeyPair blindingKey, byte[] proof,
        RistrettoPoint commitment)
    {
        this.blindingKey = blindingKey;
        this.commitment = commitment;
        Request = new(blinded, blindingKey.PublicKey, proof);
    }

    /// <summary>The request sent to the issuing server.</summary>
    public AvatarUploadCredentialRequest Request { get; }

    /// <summary>Creates a blinded request for the registered account key and rotation ID.</summary>
    public static AvatarUploadCredentialRequestContext Create(Aci aci, ZkCredentialKeyPair accountKey, ulong rotationId,
        ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("20260329_Signal_AvatarUploadCredentialRequest"u8, randomness);
        var offset = AvatarCommitment.PublicOffset(aci, rotationId);
        var commitment = offset + AvatarCommitment.PrivateOffset(accountKey);
        var key = BlindingKeyPair.Generate(sho);
        var (blinded, nonce) = key.Blind(commitment, sho);
        var witnesses = new Dictionary<string, Scalar> { ["r"] = nonce, ["a1"] = accountKey.First, ["a2"] = accountKey.Second };
        var points = AvatarCommitment.Points(blinded, offset, key.PublicKey, accountKey.GetPublicKey());
        var proof = AvatarCommitment.Statement.Prove(witnesses, points, AvatarCommitment.RequestProofLabel, sho.SqueezeAndRatchet(32));
        return new(blinded, key, proof, commitment);
    }

    /// <summary>Authenticates and opens the returned credential if its redemption window includes the current time.</summary>
    public AvatarUploadCredential Receive(AvatarUploadCredentialResponse response, GenericServerPublicParams server, ulong currentTime)
    {
        if (!CredentialTime.IsDayAligned(response.RedemptionTime) || !CredentialTime.InRedemptionWindow(response.RedemptionTime, currentTime))
            throw new CryptographicException("Invalid avatar upload credential redemption time.");

        var credential = AvatarCommitment.Builder(response.RedemptionTime, Request.Blinded)
            .Receive(server.Key, blindingKey, response.Proof);
        return new(response.RedemptionTime, credential, commitment);
    }

    /// <summary>Serializes the private request context in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Request.Blinded.Write(writer);
        writer.Write(blindingKey.PrivateKey);
        writer.WriteVector(Request.Proof);
        writer.Write(commitment);
    });

    /// <summary>Deserializes a stored avatar upload credential request context.</summary>
    public static AvatarUploadCredentialRequestContext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new AvatarUploadCredentialRequestContext(BlindedPoint.Read(ref reader), new(reader.Scalar()),
            reader.ByteVector(), reader.Point());
        reader.Finish();
        return result;
    }
}

/// <summary>A blinded avatar upload credential request bound to an account key and rotation ID.</summary>
public sealed class AvatarUploadCredentialRequest
{
    internal AvatarUploadCredentialRequest(BlindedPoint blinded, RistrettoPoint publicKey, byte[] proof) =>
        (Blinded, PublicKey, Proof) = (blinded, publicKey, proof);

    internal BlindedPoint Blinded { get; }
    internal RistrettoPoint PublicKey { get; }
    internal byte[] Proof { get; }

    /// <summary>Verifies the request against the authenticated account and its registered key and rotation ID, then issues a credential.</summary>
    public AvatarUploadCredentialResponse Issue(Aci aci, ZkCredentialPublicKey accountKey, ulong rotationId, ulong redemptionTime,
        GenericServerSecretParams server, ReadOnlySpan<byte> randomness)
    {
        if (!CredentialTime.IsDayAligned(redemptionTime))
            throw new CryptographicException("Avatar upload credential redemption time must be day-aligned.");

        var points = AvatarCommitment.Points(Blinded, AvatarCommitment.PublicOffset(aci, rotationId), PublicKey, accountKey);
        if (!AvatarCommitment.Statement.Verify(Proof, points, AvatarCommitment.RequestProofLabel))
            throw new CryptographicException("Invalid avatar upload credential request proof.");

        return new(redemptionTime, AvatarCommitment.Builder(redemptionTime, Blinded).Issue(server.Key, PublicKey, randomness));
    }

    /// <summary>Serializes the request in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Blinded.Write(writer);
        writer.Write(PublicKey);
        writer.WriteVector(Proof);
    });

    /// <summary>Deserializes an avatar upload credential request.</summary>
    public static AvatarUploadCredentialRequest Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new AvatarUploadCredentialRequest(BlindedPoint.Read(ref reader), reader.Point(), reader.ByteVector());
        reader.Finish();
        return result;
    }
}

/// <summary>A server-issued blinded avatar upload credential.</summary>
public sealed class AvatarUploadCredentialResponse
{
    internal AvatarUploadCredentialResponse(ulong redemptionTime, BlindedIssuanceProof proof) =>
        (RedemptionTime, Proof) = (redemptionTime, proof);

    internal BlindedIssuanceProof Proof { get; }

    /// <summary>The requested redemption time in Unix epoch seconds.</summary>
    public ulong RedemptionTime { get; }

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(RedemptionTime);
        Proof.Write(writer);
    });

    /// <summary>Deserializes an avatar upload credential response.</summary>
    public static AvatarUploadCredentialResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new AvatarUploadCredentialResponse(reader.UInt64(), BlindedIssuanceProof.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>A client credential that authorizes an avatar upload.</summary>
public sealed class AvatarUploadCredential
{
    private readonly Credential credential;
    private readonly RistrettoPoint commitment;

    internal AvatarUploadCredential(ulong redemptionTime, Credential credential, RistrettoPoint commitment) =>
        (RedemptionTime, this.credential, this.commitment) = (redemptionTime, credential, commitment);

    /// <summary>The redemption time in Unix epoch seconds.</summary>
    public ulong RedemptionTime { get; }

    /// <summary>Returns the avatar slot commitment in its 32-byte encoding.</summary>
    public byte[] GetCommitment() => commitment.Encode();

    /// <summary>Presents the credential with 32 bytes of fresh randomness.</summary>
    public AvatarUploadCredentialPresentation Present(GenericServerPublicParams server, ReadOnlySpan<byte> randomness) =>
        new(RedemptionTime, commitment, new PresentationProofBuilder().AddRevealedAttribute()
            .Present(server.Key, credential, randomness));

    /// <summary>Serializes the credential for local storage.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(RedemptionTime);
        credential.Write(writer);
        writer.Write(commitment);
    });

    /// <summary>Deserializes an avatar upload credential.</summary>
    public static AvatarUploadCredential Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new AvatarUploadCredential(reader.UInt64(), Credential.Read(ref reader), reader.Point());
        reader.Finish();
        return result;
    }
}

/// <summary>An avatar upload credential presentation revealing the avatar slot commitment.</summary>
public sealed class AvatarUploadCredentialPresentation
{
    private readonly RistrettoPoint commitment;
    private readonly PresentationProof proof;

    internal AvatarUploadCredentialPresentation(ulong redemptionTime, RistrettoPoint commitment, PresentationProof proof) =>
        (RedemptionTime, this.commitment, this.proof) = (redemptionTime, commitment, proof);

    /// <summary>The redemption time in Unix epoch seconds.</summary>
    public ulong RedemptionTime { get; }

    /// <summary>Returns the revealed avatar slot commitment in its 32-byte encoding.</summary>
    public byte[] GetCommitment() => commitment.Encode();

    /// <summary>Verifies the presentation and its redemption window.</summary>
    public bool Verify(GenericServerSecretParams server, ulong currentTime)
    {
        if (!CredentialTime.InRedemptionWindow(RedemptionTime, currentTime))
            return false;
        using var verifier = new PresentationProofVerifier(AvatarCommitment.CredentialLabel);
        return verifier.AddPublicAttribute(RedemptionTime).AddRevealedAttribute(commitment).Verify(server.Key, proof);
    }

    /// <summary>Serializes the presentation in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(RedemptionTime);
        writer.Write(commitment);
        proof.Write(writer);
    });

    /// <summary>Deserializes an avatar upload credential presentation.</summary>
    public static AvatarUploadCredentialPresentation Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new AvatarUploadCredentialPresentation(reader.UInt64(), reader.Point(), PresentationProof.Read(ref reader));
        reader.Finish();
        return result;
    }
}
