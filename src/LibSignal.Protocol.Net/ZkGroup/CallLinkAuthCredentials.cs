// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/call_links/auth_credential.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>A server response containing a call link authentication credential.</summary>
public sealed class CallLinkAuthCredentialResponse
{
    internal static ReadOnlySpan<byte> Label => "20230421_Signal_CallLinkAuthCredential"u8;
    private readonly byte version;
    private readonly IssuanceProof proof;

    private CallLinkAuthCredentialResponse(byte version, IssuanceProof proof) => (this.version, this.proof) = (version, proof);

    /// <summary>Issues a credential for the account and redemption day using 32 bytes of fresh randomness.</summary>
    public static CallLinkAuthCredentialResponse Issue(Aci aci, ulong redemptionTime, GenericServerSecretParams server,
        ReadOnlySpan<byte> randomness)
    {
        using var builder = new IssuanceProofBuilder(Label);
        return new(server.Version, builder.AddAttribute(Uid.FromServiceId(aci.ToServiceId()).Points)
            .AddPublicAttribute(redemptionTime).Issue(server.Key, randomness));
    }

    /// <summary>Validates an issued authentication credential for the expected account and redemption day.</summary>
    public CallLinkAuthCredential Receive(Aci aci, ulong redemptionTime, GenericServerPublicParams server)
    {
        if (version != server.Version || !CredentialTime.IsDayAligned(redemptionTime))
            throw new CryptographicException("Unexpected call link credential version or redemption time.");

        using var builder = new IssuanceProofBuilder(Label);
        return new(version, builder.AddAttribute(Uid.FromServiceId(aci.ToServiceId()).Points)
            .AddPublicAttribute(redemptionTime).Receive(server.Key, proof));
    }

    /// <summary>Serializes the credential response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(version);
        proof.Write(writer);
    });

    /// <summary>Deserializes a call link authentication credential response.</summary>
    public static CallLinkAuthCredentialResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = new CallLinkAuthCredentialResponse(CallLinkCredentialVersion.Read(ref reader), IssuanceProof.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>A received call link authentication credential.</summary>
public sealed class CallLinkAuthCredential
{
    private readonly byte version;
    private readonly Credential credential;

    internal CallLinkAuthCredential(byte version, Credential credential) => (this.version, this.credential) = (version, credential);

    /// <summary>Presents the credential for the requested link with 32 bytes of fresh randomness.</summary>
    public CallLinkAuthCredentialPresentation Present(Aci aci, ulong redemptionTime, GenericServerPublicParams server,
        CallLinkSecretParams link, ReadOnlySpan<byte> randomness)
    {
        if (version != server.Version)
            throw new ArgumentException("The server parameter version differs from the credential version.", nameof(server));

        var uid = Uid.FromServiceId(aci.ToServiceId()).Points;
        var proof = new PresentationProofBuilder().AddAttribute(uid, link.Key)
            .Present(server.Key, credential, randomness, server.Mode);
        return new(version, proof, link.Key.Encrypt(uid), redemptionTime);
    }

    /// <summary>Serializes the credential for local storage.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(version);
        credential.Write(writer);
    });

    /// <summary>Deserializes a stored call link authentication credential.</summary>
    public static CallLinkAuthCredential Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = new CallLinkAuthCredential(CallLinkCredentialVersion.Read(ref reader), Credential.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>A call link authentication presentation for the calling server.</summary>
public sealed class CallLinkAuthCredentialPresentation
{
    private readonly byte version;
    private readonly PresentationProof proof;

    internal CallLinkAuthCredentialPresentation(byte version, PresentationProof proof, AttributePoints ciphertext, ulong redemptionTime) =>
        (this.version, this.proof, UserId, RedemptionTime) = (version, proof, new UuidCiphertext(ciphertext), redemptionTime);

    /// <summary>The account identifier encrypted to the call link.</summary>
    public UuidCiphertext UserId { get; }

    /// <summary>The redemption time in Unix epoch seconds.</summary>
    public ulong RedemptionTime { get; }

    /// <summary>Verifies the presentation and its redemption window using the server parameters for this credential version.</summary>
    public bool Verify(GenericServerSecretParams server, CallLinkPublicParams link, ulong currentTime)
    {
        if (version != server.Version || !CredentialTime.InRedemptionWindow(RedemptionTime, currentTime))
            return false;
        using var verifier = new PresentationProofVerifier(CallLinkAuthCredentialResponse.Label);
        return verifier.AddAttribute(UserId.Points, link.Key).AddPublicAttribute(RedemptionTime).Verify(server.Key, proof);
    }

    /// <summary>Verifies the presentation with legacy or standard parameters according to its version.</summary>
    public bool VerifyAgainstAppropriateParams(GenericServerSecretParams legacy, GenericServerSecretParams standard,
        CallLinkPublicParams link, ulong currentTime) => Verify(CallLinkCredentialVersion.Select(version, legacy, standard), link, currentTime);

    /// <summary>Serializes the presentation in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(version);
        proof.Write(writer);
        UserId.Points.Write(writer);
        writer.Write(RedemptionTime);
    });

    /// <summary>Deserializes a call link authentication presentation.</summary>
    public static CallLinkAuthCredentialPresentation Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = new CallLinkAuthCredentialPresentation(CallLinkCredentialVersion.Read(ref reader), PresentationProof.Read(ref reader),
            AttributePoints.Read(ref reader), reader.UInt64());
        reader.Finish();
        return result;
    }
}
