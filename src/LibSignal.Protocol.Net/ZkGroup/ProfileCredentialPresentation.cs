// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/profiles/profile_key_credential_presentation.rs and rust/zkgroup/src/api/server_params.rs (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>A profile key credential presentation carrying encrypted account and profile attributes.</summary>
public sealed class ProfileKeyCredentialPresentation
{
    private const byte CurrentVersion = 3;
    private readonly LegacyPresentationProof? proof;
    private readonly byte[]? legacyEncoding;

    internal ProfileKeyCredentialPresentation(LegacyPresentationProof proof, AttributePoints uid, AttributePoints profile,
        ulong expirationTime)
        : this(proof, uid, profile, expirationTime, null) { }

    private ProfileKeyCredentialPresentation(LegacyPresentationProof? proof, AttributePoints uid, AttributePoints profile,
        ulong? expirationTime, byte[]? legacyEncoding)
    {
        this.proof = proof;
        this.legacyEncoding = legacyEncoding;
        UidCiphertext = new(uid);
        ProfileKeyCiphertext = new(profile);
        ExpirationTime = expirationTime;
    }

    /// <summary>The encrypted account identifier.</summary>
    public UuidCiphertext UidCiphertext { get; }

    /// <summary>The encrypted profile key.</summary>
    public ProfileKeyCiphertext ProfileKeyCiphertext { get; }

    /// <summary>The expiration in Unix epoch seconds, when present in the encoding.</summary>
    public ulong? ExpirationTime { get; }

    /// <summary>Verifies a current presentation and checks that the credential has yet to expire.</summary>
    public bool Verify(ServerSecretParams server, GroupPublicParams group, ulong currentTime)
    {
        if (proof is null || ExpirationTime is not ulong expiration || expiration <= currentTime)
            return false;
        var key = server.ExpiringProfileKey;
        var identity = RistrettoPoint.Identity;
        var z = proof.ComputeZ(key, [identity, identity, identity, identity, LegacyProofs.ExpirationPoint(expiration)]);
        return ProfileCredentialProofs.Presentation.Verify(proof.Proof,
            ProfileCredentialProofs.PresentationPoints(key.Public, group.UidKey, group.ProfileKey, proof, z,
                UidCiphertext.Points, ProfileKeyCiphertext.Points), []);
    }

    /// <summary>Serializes the presentation in libsignal bincode format.</summary>
    public byte[] Serialize() => legacyEncoding is not null ? (byte[])legacyEncoding.Clone() : Bincode.Serialize(writer =>
    {
        writer.Write(CurrentVersion);
        proof!.Write(writer);
        UidCiphertext.Points.Write(writer);
        ProfileKeyCiphertext.Points.Write(writer);
        writer.Write(ExpirationTime!.Value);
    });

    /// <summary>Deserializes current and historical presentations.</summary>
    public static ProfileKeyCredentialPresentation Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        byte version = reader.Byte();
        switch (version)
        {
            case 0 or 1:
                for (int i = 0; i < 8; i++)
                    _ = reader.Point();
                _ = reader.ByteVector();
                return Finish(ref reader, null, bytes.ToArray(), false);
            case 2 or CurrentVersion:
                var proof = LegacyPresentationProof.Read(ref reader, 5);
                return Finish(ref reader, version == CurrentVersion ? proof : null,
                    version == CurrentVersion ? null : bytes.ToArray(), true);
            default:
                throw new FormatException("Invalid profile credential presentation version.");
        }
    }

    private static ProfileKeyCredentialPresentation Finish(ref BincodeReader reader, LegacyPresentationProof? proof,
        byte[]? legacy, bool hasExpiration)
    {
        var uid = AttributePoints.Read(ref reader);
        var profile = AttributePoints.Read(ref reader);
        ulong? expiration = hasExpiration ? reader.UInt64() : null;
        reader.Finish();
        return new(proof, uid, profile, expiration, legacy);
    }

    /// <summary>Returns a structurally valid legacy presentation carrying the same ciphertexts.</summary>
    public byte[] ToStructurallyValidLegacyPresentation() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        for (int i = 0; i < 8; i++)
            writer.Write(RistrettoPoint.BasePoint);
        writer.WriteVector(new byte[0x140]);
        UidCiphertext.Points.Write(writer);
        ProfileKeyCiphertext.Points.Write(writer);
    });
}
