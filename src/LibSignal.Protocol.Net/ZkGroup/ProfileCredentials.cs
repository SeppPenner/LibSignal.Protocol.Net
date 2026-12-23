// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/profiles/profile_key_credential_request_context.rs, rust/zkgroup/src/api/profiles/profile_key_credential_request.rs, rust/zkgroup/src/api/profiles/expiring_profile_key_credential_response.rs, rust/zkgroup/src/api/profiles/expiring_profile_key_credential.rs, rust/zkgroup/src/api/server_params.rs and rust/zkgroup/src/crypto/profile_key_credential_request.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>The client's private state for an expiring profile key credential request.</summary>
public sealed class ProfileKeyCredentialRequestContext
{
    private readonly Scalar key, nonce1, nonce2;

    private ProfileKeyCredentialRequestContext(Aci aci, ProfileKey profileKey, Scalar key, Scalar nonce1, Scalar nonce2,
        ProfileKeyCredentialRequest request) =>
        (Aci, ProfileKey, this.key, this.nonce1, this.nonce2, Request) = (aci, profileKey, key, nonce1, nonce2, request);

    /// <summary>The account associated with the request.</summary>
    public Aci Aci { get; }

    /// <summary>The profile key associated with the request.</summary>
    public ProfileKey ProfileKey { get; }

    /// <summary>The public request to send to the issuer.</summary>
    public ProfileKeyCredentialRequest Request { get; }

    /// <summary>Creates a blinded request for an account and profile key from 32 bytes of randomness.</summary>
    public static ProfileKeyCredentialRequestContext Create(Aci aci, ProfileKey profileKey, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded(
            "Signal_ZKGroup_20200424_Random_ServerPublicParams_CreateProfileKeyCredentialRequestContext"u8, randomness);
        var points = profileKey.ToPoints(aci);
        var (commitment, commitmentNonce) = profileKey.CommitmentWithNonce(aci, points);
        var key = sho.GetScalar();
        var publicKey = key * RistrettoPoint.BasePoint;
        var r1 = sho.GetScalar();
        var r2 = sho.GetScalar();
        var d = new AttributePoints(r1 * RistrettoPoint.BasePoint, r1 * publicKey + points.First);
        var e = new AttributePoints(r2 * RistrettoPoint.BasePoint, r2 * publicKey + points.Second);
        var scalars = new Dictionary<string, Scalar> { ["y"] = key, ["r1"] = r1, ["r2"] = r2, ["j3"] = commitmentNonce };
        var proof = ProfileCredentialProofs.Request.Prove(scalars,
            ProfileCredentialProofs.RequestPoints(publicKey, d, e, commitment), [], sho.SqueezeAndRatchet(32));
        return new(aci, profileKey, key, r1, r2, new(publicKey, d, e, proof));
    }

    /// <summary>Verifies the response, checks its lifetime and opens the credential.</summary>
    public ExpiringProfileKeyCredential Receive(ServerPublicParams server, ExpiringProfileKeyCredentialResponse response,
        ulong currentTime)
    {
        ulong remaining = response.ExpirationTime > currentTime ? response.ExpirationTime - currentTime : 0;
        if (!CredentialTime.IsDayAligned(response.ExpirationTime) || remaining / CredentialTime.SecondsPerDay is 0 or > 7)
            throw new CryptographicException("Invalid profile key credential expiration time.");

        var uid = Uid.FromServiceId(Aci.ToServiceId());
        var expiration = LegacyProofs.ExpirationPoint(response.ExpirationTime);
        if (!ProfileCredentialProofs.Issuance.Verify(response.Proof,
            ProfileCredentialProofs.IssuancePoints(server.ExpiringProfileKey, Request, response.Blinded, uid.Points, expiration), []))
            throw new CryptographicException("Invalid profile key credential response.");
        return new(response.Blinded.Open(key), Aci, ProfileKey, response.ExpirationTime);
    }

    /// <summary>Serializes the private request context in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(Aci.ToBinary());
        writer.Write(ProfileKey.Serialize());
        writer.Write(key);
        writer.Write(Request.PublicKey);
        writer.Write(nonce1);
        writer.Write(nonce2);
        Request.WriteCiphertextAndProof(writer);
    });

    /// <summary>Deserializes an expiring profile key credential request context.</summary>
    public static ProfileKeyCredentialRequestContext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var aci = new Aci(new Guid(reader.Take(16), bigEndian: true));
        var profileKey = new ProfileKey(reader.Take(32));
        var key = reader.Scalar();
        var publicKey = reader.Point();
        var nonce1 = reader.Scalar();
        var nonce2 = reader.Scalar();
        var result = new ProfileKeyCredentialRequestContext(aci, profileKey, key, nonce1, nonce2,
            ProfileKeyCredentialRequest.ReadCiphertextAndProof(ref reader, publicKey));
        reader.Finish();
        return result;
    }
}

/// <summary>A proven request for a blinded expiring profile key credential.</summary>
public sealed class ProfileKeyCredentialRequest
{
    internal ProfileKeyCredentialRequest(RistrettoPoint publicKey, AttributePoints d, AttributePoints e, byte[] proof) =>
        (PublicKey, D, E, Proof) = (publicKey, d, e, proof);

    internal RistrettoPoint PublicKey { get; }
    internal AttributePoints D { get; }
    internal AttributePoints E { get; }
    internal byte[] Proof { get; }

    /// <summary>Validates the request against the registered commitment and issues a blinded credential.</summary>
    public ExpiringProfileKeyCredentialResponse Issue(ServerSecretParams server, Aci aci, ProfileKeyCommitment commitment,
        ulong expirationTime, ReadOnlySpan<byte> randomness)
    {
        if (!ProfileCredentialProofs.Request.Verify(Proof, ProfileCredentialProofs.RequestPoints(PublicKey, D, E, commitment), []))
            throw new CryptographicException("Invalid profile key credential request.");

        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20220508_Random_ServerSecretParams_IssueExpiringProfileKeyCredential"u8,
            randomness);
        var key = server.ExpiringProfileKey;
        var uid = Uid.FromServiceId(aci.ToServiceId()).Points;
        var expiration = LegacyProofs.ExpirationPoint(expirationTime);
        var credential = key.ComputeCredential([uid.First, uid.Second], sho);
        var r = sho.GetScalar();
        var s1 = r * RistrettoPoint.BasePoint + key.Y[2] * D.First + key.Y[3] * E.First;
        var s2 = r * PublicKey + credential.V + key.Y[4] * expiration + key.Y[2] * D.Second + key.Y[3] * E.Second;
        var blinded = new LegacyBlindedCredential(credential.T, credential.U, s1, s2);
        var proof = ProfileCredentialProofs.Issuance.Prove(LegacyProofs.IssuanceScalars(key, r, 5),
            ProfileCredentialProofs.IssuancePoints(key.Public, this, blinded, uid, expiration), [], sho.SqueezeAndRatchet(32));
        return new(blinded, expirationTime, proof);
    }

    /// <summary>Serializes the request in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(PublicKey);
        WriteCiphertextAndProof(writer);
    });

    /// <summary>Deserializes a profile key credential request.</summary>
    public static ProfileKeyCredentialRequest Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var publicKey = reader.Point();
        var result = ReadCiphertextAndProof(ref reader, publicKey);
        reader.Finish();
        return result;
    }

    internal void WriteCiphertextAndProof(BinaryWriter writer)
    {
        D.Write(writer);
        E.Write(writer);
        writer.WriteVector(Proof);
    }

    internal static ProfileKeyCredentialRequest ReadCiphertextAndProof(ref BincodeReader reader, RistrettoPoint publicKey) =>
        new(publicKey, AttributePoints.Read(ref reader), AttributePoints.Read(ref reader), reader.ByteVector());
}

/// <summary>A server-issued blinded expiring profile key credential with its proof.</summary>
public sealed class ExpiringProfileKeyCredentialResponse
{
    internal ExpiringProfileKeyCredentialResponse(LegacyBlindedCredential blinded, ulong expirationTime, byte[] proof) =>
        (Blinded, ExpirationTime, Proof) = (blinded, expirationTime, proof);

    internal LegacyBlindedCredential Blinded { get; }
    internal byte[] Proof { get; }

    /// <summary>The expiration time in Unix epoch seconds.</summary>
    public ulong ExpirationTime { get; }

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Blinded.Write(writer);
        writer.Write(ExpirationTime);
        writer.WriteVector(Proof);
    });

    /// <summary>Deserializes an expiring profile key credential response.</summary>
    public static ExpiringProfileKeyCredentialResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ExpiringProfileKeyCredentialResponse(LegacyBlindedCredential.Read(ref reader), reader.UInt64(), reader.ByteVector());
        reader.Finish();
        return result;
    }
}

/// <summary>A received expiring credential for a profile key and account.</summary>
public sealed class ExpiringProfileKeyCredential
{
    private readonly Credential credential;
    private readonly ProfileKey profileKey;

    internal ExpiringProfileKeyCredential(Credential credential, Aci aci, ProfileKey profileKey, ulong expirationTime) =>
        (this.credential, Aci, this.profileKey, ExpirationTime) = (credential, aci, profileKey, expirationTime);

    /// <summary>The account associated with the credential.</summary>
    public Aci Aci { get; }

    /// <summary>The expiration time in Unix epoch seconds.</summary>
    public ulong ExpirationTime { get; }

    /// <summary>Creates a presentation for a group using 32 bytes of fresh randomness.</summary>
    public ProfileKeyCredentialPresentation Present(ServerPublicParams server, GroupSecretParams group, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded(
            "Signal_ZKGroup_20220508_Random_ServerPublicParams_CreateExpiringProfileKeyCredentialPresentation"u8, randomness);
        var uid = Uid.FromServiceId(Aci.ToServiceId()).Points;
        var profile = profileKey.ToPoints(Aci);
        var uidCiphertext = group.UidKey.Encrypt(uid);
        var profileCiphertext = group.ProfileKey.Encrypt(profile);

        var z = sho.GetScalar();
        RistrettoPoint[] cy =
        [
            z * LegacySystem.Gy[0] + uid.First,
            z * LegacySystem.Gy[1] + uid.Second,
            z * LegacySystem.Gy[2] + profile.First,
            z * LegacySystem.Gy[3] + profile.Second,
            z * LegacySystem.Gy[4],
        ];
        var proof = new LegacyPresentationProof(z * LegacySystem.Gx0 + credential.U,
            z * LegacySystem.Gx1 + credential.T * credential.U, cy, z * LegacySystem.Gv + credential.V, []);
        var witnesses = new Dictionary<string, Scalar>
        {
            ["z"] = z, ["t"] = credential.T, ["z0"] = -z * credential.T,
            ["a1"] = group.UidKey.First, ["a2"] = group.UidKey.Second,
            ["b1"] = group.ProfileKey.First, ["b2"] = group.ProfileKey.Second,
            ["z1"] = -z * group.UidKey.First, ["z2"] = -z * group.ProfileKey.First,
        };
        var arguments = ProfileCredentialProofs.PresentationPoints(server.ExpiringProfileKey, group.UidKey.PublicKey,
            group.ProfileKey.PublicKey, proof, z * server.ExpiringProfileKey.I, uidCiphertext, profileCiphertext);
        return new(proof with { Proof = ProfileCredentialProofs.Presentation.Prove(witnesses, arguments, [], sho.SqueezeAndRatchet(32)) },
            uidCiphertext, profileCiphertext, ExpirationTime);
    }

    /// <summary>Serializes the credential for local storage.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        credential.Write(writer);
        writer.Write(Aci.ToBinary());
        writer.Write(profileKey.Serialize());
        writer.Write(ExpirationTime);
    });

    /// <summary>Deserializes a stored expiring profile key credential.</summary>
    public static ExpiringProfileKeyCredential Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ExpiringProfileKeyCredential(Credential.Read(ref reader),
            new(new Guid(reader.Take(16), bigEndian: true)), new(reader.Take(32)), reader.UInt64());
        reader.Finish();
        return result;
    }
}
