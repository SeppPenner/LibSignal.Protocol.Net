// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/backups/auth_credential.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>The backup entitlement authenticated by a backup credential.</summary>
public enum BackupLevel : byte
{
    /// <summary>A free backup entitlement.</summary>
    Free = 200,
    /// <summary>A paid backup entitlement.</summary>
    Paid = 201,
}

/// <summary>The part of the backup service for which a credential is issued.</summary>
public enum BackupCredentialType : byte
{
    /// <summary>A credential for message backups.</summary>
    Messages = 1,
    /// <summary>A credential for media backups.</summary>
    Media = 2,
}

internal readonly record struct BackupAttributes(ulong RedemptionTime, BackupLevel Level, BackupCredentialType Type)
{
    internal static ReadOnlySpan<byte> Label => "20231003_Signal_BackupAuthCredential"u8;

    internal static RistrettoPoint IdPoint(ReadOnlySpan<byte> id)
    {
        using var sho = ZkGroupSho.Create("20231003_Signal_BackupId"u8, id);
        return sho.GetPoint();
    }

    internal BlindedIssuanceProofBuilder Builder(BlindedPoint id)
    {
        using var builder = new IssuanceProofBuilder(Label);
        return builder.AddPublicAttribute(RedemptionTime).AddPublicAttribute((ulong)Level)
            .AddPublicAttribute((ulong)Type).WithBlindedAttributes(id);
    }

    internal static BackupLevel ReadLevel(ref BincodeReader reader) => reader.UInt64() switch
    {
        200 => BackupLevel.Free,
        201 => BackupLevel.Paid,
        _ => throw new FormatException("Invalid backup level."),
    };

    internal static BackupCredentialType ReadType(ref BincodeReader reader) => reader.UInt64() switch
    {
        1 => BackupCredentialType.Messages,
        2 => BackupCredentialType.Media,
        _ => throw new FormatException("Invalid backup credential type."),
    };

    internal void Write(BinaryWriter writer)
    {
        writer.Write(RedemptionTime);
        writer.Write((ulong)Level);
        writer.Write((ulong)Type);
    }

    internal static BackupAttributes Read(ref BincodeReader reader) => new(reader.UInt64(), ReadLevel(ref reader), ReadType(ref reader));
}

/// <summary>The private client state for a deterministic backup credential request.</summary>
public sealed class BackupAuthCredentialRequestContext
{
    private readonly byte[] id;
    private readonly BlindingKeyPair key;

    private BackupAuthCredentialRequestContext(byte[] id, BlindedPoint blinded, BlindingKeyPair key)
    {
        this.id = id;
        this.key = key;
        Request = new(blinded, key.PublicKey);
    }

    /// <summary>The blinded request sent to the issuer.</summary>
    public BackupAuthCredentialRequest Request { get; }

    /// <summary>Derives a backup credential request from a backup key and account identifier.</summary>
    public static BackupAuthCredentialRequestContext Create(BackupKey backupKey, Aci aci)
    {
        var id = backupKey.DeriveBackupId(aci);
        using var sho = new ShoHmacSha256("20231003_Signal_BackupAuthCredentialRequest"u8);
        sho.AbsorbAndRatchet(aci.ToBinary());
        var bytes = backupKey.Serialize();
        sho.AbsorbAndRatchet(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        var key = BlindingKeyPair.Generate(sho);
        var (blinded, _) = key.Blind(BackupAttributes.IdPoint(id), sho);
        return new(id, blinded, key);
    }

    /// <summary>Authenticates and opens a backup credential for the expected redemption day and type.</summary>
    public BackupAuthCredential Receive(BackupAuthCredentialResponse response, GenericServerPublicParams server,
        ulong expectedRedemptionTime, BackupCredentialType expectedType)
    {
        var attributes = response.Attributes;
        if (attributes.RedemptionTime != expectedRedemptionTime || attributes.Type != expectedType ||
            !CredentialTime.IsDayAligned(attributes.RedemptionTime))
            throw new CryptographicException("Unexpected backup credential redemption time or type.");

        var credential = attributes.Builder(Request.Blinded).Receive(server.Key, key, response.Proof);
        return new(credential, id, attributes);
    }

    /// <summary>Serializes the private request context in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Request.Blinded.Write(writer);
        writer.Write(id);
        writer.Write(key.PrivateKey);
    });

    /// <summary>Deserializes a backup credential request context.</summary>
    public static BackupAuthCredentialRequestContext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var blinded = BlindedPoint.Read(ref reader);
        var result = new BackupAuthCredentialRequestContext(reader.Take(BackupKey.BackupIdLength).ToArray(),
            blinded, new BlindingKeyPair(reader.Scalar()));
        reader.Finish();
        return result;
    }
}

/// <summary>A request for a backup credential containing a blinded backup identifier.</summary>
public sealed class BackupAuthCredentialRequest
{
    internal BackupAuthCredentialRequest(BlindedPoint blinded, RistrettoPoint publicKey) => (Blinded, PublicKey) = (blinded, publicKey);
    internal BlindedPoint Blinded { get; }
    internal RistrettoPoint PublicKey { get; }

    /// <summary>Issues a backup credential with 32 bytes of fresh randomness.</summary>
    public BackupAuthCredentialResponse Issue(GenericServerSecretParams server, ulong redemptionTime,
        BackupLevel level, BackupCredentialType type, ReadOnlySpan<byte> randomness)
    {
        if (level is not (BackupLevel.Free or BackupLevel.Paid))
            throw new ArgumentOutOfRangeException(nameof(level));
        if (type is not (BackupCredentialType.Messages or BackupCredentialType.Media))
            throw new ArgumentOutOfRangeException(nameof(type));

        var attributes = new BackupAttributes(redemptionTime, level, type);
        var proof = attributes.Builder(Blinded).Issue(server.Key, PublicKey, randomness);
        return new(attributes, proof);
    }

    /// <summary>Serializes the request in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Blinded.Write(writer);
        writer.Write(PublicKey);
    });

    /// <summary>Deserializes a backup credential request.</summary>
    public static BackupAuthCredentialRequest Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new BackupAuthCredentialRequest(BlindedPoint.Read(ref reader), reader.Point());
        reader.Finish();
        return result;
    }
}

/// <summary>A blinded backup credential response from the issuing server.</summary>
public sealed class BackupAuthCredentialResponse
{
    internal BackupAuthCredentialResponse(BackupAttributes attributes, BlindedIssuanceProof proof) =>
        (Attributes, Proof) = (attributes, proof);

    internal BackupAttributes Attributes { get; }
    internal BlindedIssuanceProof Proof { get; }

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Attributes.Write(writer);
        Proof.Write(writer);
    });

    /// <summary>Deserializes a backup credential response.</summary>
    public static BackupAuthCredentialResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new BackupAuthCredentialResponse(BackupAttributes.Read(ref reader), BlindedIssuanceProof.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>An issued backup credential with its corresponding backup ID.</summary>
public sealed class BackupAuthCredential
{
    private readonly Credential credential;
    private readonly byte[] id;
    private readonly BackupAttributes attributes;

    internal BackupAuthCredential(Credential credential, byte[] id, BackupAttributes attributes) =>
        (this.credential, this.id, this.attributes) = (credential, id, attributes);

    /// <summary>The backup entitlement granted by the issuer.</summary>
    public BackupLevel Level => attributes.Level;

    /// <summary>The backup service for which this credential was issued.</summary>
    public BackupCredentialType Type => attributes.Type;

    /// <summary>Returns the account-bound backup ID.</summary>
    public byte[] GetBackupId() => (byte[])id.Clone();

    /// <summary>Presents the credential with 32 bytes of fresh randomness.</summary>
    public BackupAuthCredentialPresentation Present(GenericServerPublicParams server, ReadOnlySpan<byte> randomness) =>
        new(attributes, new PresentationProofBuilder().AddRevealedAttribute()
            .Present(server.Key, credential, randomness), id);

    /// <summary>Serializes the credential for local storage.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        attributes.Write(writer);
        credential.Write(writer);
        writer.Write(id);
    });

    /// <summary>Deserializes a stored backup credential.</summary>
    public static BackupAuthCredential Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var attributes = BackupAttributes.Read(ref reader);
        var result = new BackupAuthCredential(Credential.Read(ref reader), reader.Take(BackupKey.BackupIdLength).ToArray(), attributes);
        reader.Finish();
        return result;
    }
}

/// <summary>A backup credential presentation revealing the backup ID and entitlements.</summary>
public sealed class BackupAuthCredentialPresentation
{
    private readonly BackupAttributes attributes;
    private readonly PresentationProof proof;
    private readonly byte[] id;

    internal BackupAuthCredentialPresentation(BackupAttributes attributes, PresentationProof proof, byte[] id) =>
        (this.attributes, this.proof, this.id) = (attributes, proof, id);

    /// <summary>The granted backup level.</summary>
    public BackupLevel Level => attributes.Level;

    /// <summary>The backup service for which the credential was issued.</summary>
    public BackupCredentialType Type => attributes.Type;

    /// <summary>Returns the revealed backup ID.</summary>
    public byte[] GetBackupId() => (byte[])id.Clone();

    /// <summary>Verifies the proof and its redemption window.</summary>
    public bool Verify(GenericServerSecretParams server, ulong currentTime)
    {
        if (!CredentialTime.InRedemptionWindow(attributes.RedemptionTime, currentTime))
            return false;
        using var verifier = new PresentationProofVerifier(BackupAttributes.Label);
        return verifier.AddPublicAttribute(attributes.RedemptionTime).AddPublicAttribute((ulong)Level)
            .AddPublicAttribute((ulong)Type).AddRevealedAttribute(BackupAttributes.IdPoint(id)).Verify(server.Key, proof);
    }

    /// <summary>Serializes this presentation in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write((ulong)Level);
        writer.Write((ulong)Type);
        writer.Write(attributes.RedemptionTime);
        proof.Write(writer);
        writer.Write(id);
    });

    /// <summary>Deserializes a backup credential presentation.</summary>
    public static BackupAuthCredentialPresentation Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var level = BackupAttributes.ReadLevel(ref reader);
        var type = BackupAttributes.ReadType(ref reader);
        var attributes = new BackupAttributes(reader.UInt64(), level, type);
        var result = new BackupAuthCredentialPresentation(attributes, PresentationProof.Read(ref reader),
            reader.Take(BackupKey.BackupIdLength).ToArray());
        reader.Finish();
        return result;
    }
}
