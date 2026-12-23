// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/auth/auth_credential_with_pni/zkc.rs, rust/zkgroup/src/api/auth/auth_credential_with_pni.rs and rust/zkgroup/src/api/server_params.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>A server response to a request for a group authentication credential.</summary>
public sealed class AuthCredentialWithPniResponse
{
    internal static ReadOnlySpan<byte> Label => "20240222_Signal_AuthCredentialZkc"u8;
    private const byte Version = 3;
    private readonly IssuanceProof proof;

    private AuthCredentialWithPniResponse(IssuanceProof proof) => this.proof = proof;

    /// <summary>Issues a credential for an account and its PNI on the specified redemption day.</summary>
    public static AuthCredentialWithPniResponse Issue(ServerSecretParams server, Aci aci, Pni pni,
        ulong redemptionTime, ReadOnlySpan<byte> randomness) =>
        Issue(server, aci, Uid.FromServiceId(pni.ToServiceId()), redemptionTime, randomness);

    /// <summary>Issues a credential for an account without a PNI using its assigned salt.</summary>
    public static AuthCredentialWithPniResponse IssueWithoutPni(ServerSecretParams server, Aci aci,
        ReadOnlySpan<byte> pniSalt, ulong redemptionTime, ReadOnlySpan<byte> randomness) =>
        Issue(server, aci, Uid.FalsePni(aci, pniSalt), redemptionTime, randomness);

    private static AuthCredentialWithPniResponse Issue(ServerSecretParams server, Aci aci, Uid pni,
        ulong redemptionTime, ReadOnlySpan<byte> randomness)
    {
        using var builder = new IssuanceProofBuilder(Label);
        return new(builder.AddAttribute(Uid.FromServiceId(aci.ToServiceId()).Points).AddAttribute(pni.Points)
            .AddPublicAttribute(redemptionTime).Issue(server.CredentialKey, randomness));
    }

    /// <summary>Receives and verifies a credential for an account and its PNI.</summary>
    public AuthCredentialWithPni Receive(ServerPublicParams server, Aci aci, Pni pni, ulong redemptionTime) =>
        Receive(server, aci, Uid.FromServiceId(pni.ToServiceId()), redemptionTime);

    /// <summary>Receives and verifies a credential for an account without a PNI.</summary>
    public AuthCredentialWithPni ReceiveWithoutPni(ServerPublicParams server, Aci aci, ReadOnlySpan<byte> pniSalt,
        ulong redemptionTime) => Receive(server, aci, Uid.FalsePni(aci, pniSalt), redemptionTime);

    private AuthCredentialWithPni Receive(ServerPublicParams server, Aci aci, Uid pni, ulong redemptionTime)
    {
        if (!CredentialTime.IsDayAligned(redemptionTime))
            throw new CryptographicException("Authentication credential redemption time must be day-aligned.");
        var uid = Uid.FromServiceId(aci.ToServiceId());
        using var builder = new IssuanceProofBuilder(Label);
        var credential = builder.AddAttribute(uid.Points).AddAttribute(pni.Points).AddPublicAttribute(redemptionTime)
            .Receive(server.CredentialKey, proof);
        return new(credential, uid, pni, redemptionTime);
    }

    /// <summary>Serializes the versioned authentication credential response.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(Version);
        proof.Write(writer);
    });

    /// <summary>Deserializes a zkcredential authentication response.</summary>
    public static AuthCredentialWithPniResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(Version);
        var result = new AuthCredentialWithPniResponse(IssuanceProof.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>A group authentication credential for an account and its real or derived PNI.</summary>
public sealed class AuthCredentialWithPni
{
    private const byte Version = 3;
    private readonly Credential credential;
    private readonly Uid aci;
    private readonly Uid pni;

    internal AuthCredentialWithPni(Credential credential, Uid aci, Uid pni, ulong redemptionTime) =>
        (this.credential, this.aci, this.pni, RedemptionTime) = (credential, aci, pni, redemptionTime);

    /// <summary>The day-aligned redemption time in Unix epoch seconds.</summary>
    public ulong RedemptionTime { get; }

    /// <summary>Creates a group presentation using fresh 32-byte randomness.</summary>
    public AuthCredentialPresentation Present(ServerPublicParams server, GroupSecretParams group, ReadOnlySpan<byte> randomness)
    {
        var proof = new PresentationProofBuilder().AddAttribute(aci.Points, group.UidKey).AddAttribute(pni.Points, group.UidKey)
            .Present(server.CredentialKey, credential, randomness, CredentialMode.Legacy);
        return new(proof, group.UidKey.Encrypt(aci.Points), group.UidKey.Encrypt(pni.Points), RedemptionTime);
    }

    /// <summary>Serializes the credential for local storage.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(Version);
        credential.Write(writer);
        aci.Write(writer);
        pni.Write(writer);
        writer.Write(RedemptionTime);
    });

    /// <summary>Deserializes a stored group authentication credential.</summary>
    public static AuthCredentialWithPni Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(Version);
        var result = new AuthCredentialWithPni(Credential.Read(ref reader), Uid.Read(ref reader), Uid.Read(ref reader), reader.UInt64());
        reader.Finish();
        return result;
    }
}

/// <summary>A presentation of a group authentication credential with PNI.</summary>
public sealed class AuthCredentialPresentation
{
    private const byte Version = 3;
    private readonly PresentationProof proof;

    internal AuthCredentialPresentation(PresentationProof proof, AttributePoints aci, AttributePoints pni, ulong redemptionTime)
    {
        this.proof = proof;
        AciCiphertext = new(aci);
        PniCiphertext = new(pni);
        RedemptionTime = redemptionTime;
    }

    /// <summary>The account identifier encrypted to the group.</summary>
    public UuidCiphertext AciCiphertext { get; }

    /// <summary>The real or derived PNI encrypted to the group.</summary>
    public UuidCiphertext PniCiphertext { get; }

    /// <summary>The credential redemption time in Unix epoch seconds.</summary>
    public ulong RedemptionTime { get; }

    /// <summary>Checks the presentation and its redemption window using the server parameters.</summary>
    public bool Verify(ServerSecretParams server, GroupPublicParams group, ulong currentTime)
    {
        if (!CredentialTime.InRedemptionWindow(RedemptionTime, currentTime))
            return false;
        using var verifier = new PresentationProofVerifier(AuthCredentialWithPniResponse.Label);
        return verifier.AddAttribute(AciCiphertext.Points, group.UidKey).AddAttribute(PniCiphertext.Points, group.UidKey)
            .AddPublicAttribute(RedemptionTime).Verify(server.CredentialKey, proof);
    }

    /// <summary>Serializes the presentation in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(Version);
        proof.Write(writer);
        AciCiphertext.Points.Write(writer);
        PniCiphertext.Points.Write(writer);
        writer.Write(RedemptionTime);
    });

    /// <summary>Deserializes a version-four group authentication presentation.</summary>
    public static AuthCredentialPresentation Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(Version);
        var result = new AuthCredentialPresentation(PresentationProof.Read(ref reader),
            AttributePoints.Read(ref reader), AttributePoints.Read(ref reader), reader.UInt64());
        reader.Finish();
        return result;
    }
}
