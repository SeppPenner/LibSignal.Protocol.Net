// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/server_params.rs and rust/zkgroup/src/crypto/signature.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>Secret server parameters for group credentials, endorsements, and notary signatures.</summary>
public sealed partial class ServerSecretParams
{
    private readonly LegacyCredentialKey authKey;
    private readonly LegacyCredentialKey oldProfileKey;
    private readonly LegacyCredentialKey pniKey;
    private readonly LegacyCredentialKey authWithPniKey;
    private readonly Scalar signatureKey;
    private readonly RistrettoPoint signaturePublicKey;

    internal LegacyCredentialKey ReceiptKey { get; }
    internal LegacyCredentialKey ExpiringProfileKey { get; }
    internal CredentialKeyPair CredentialKey { get; }
    internal EndorsementRootKey EndorsementKey { get; }

    private ServerSecretParams(LegacyCredentialKey authKey, LegacyCredentialKey oldProfileKey,
        Scalar signatureKey, RistrettoPoint signaturePublicKey, LegacyCredentialKey receiptKey,
        LegacyCredentialKey pniKey, LegacyCredentialKey expiringProfileKey, LegacyCredentialKey authWithPniKey,
        CredentialKeyPair credentialKey, EndorsementRootKey endorsementKey)
    {
        this.authKey = authKey;
        this.oldProfileKey = oldProfileKey;
        this.signatureKey = signatureKey;
        this.signaturePublicKey = signaturePublicKey;
        this.pniKey = pniKey;
        this.authWithPniKey = authWithPniKey;
        ReceiptKey = receiptKey;
        ExpiringProfileKey = expiringProfileKey;
        CredentialKey = credentialKey;
        EndorsementKey = endorsementKey;
    }

    /// <summary>Generates secret server parameters with the system CSPRNG.</summary>
    public static ServerSecretParams Generate() => Generate(RandomNumberGenerator.GetBytes(32));

    /// <summary>Generates secret server parameters from 32 bytes of randomness.</summary>
    public static ServerSecretParams Generate(ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20200424_Random_ServerSecretParams_Generate"u8, randomness);
        var auth = LegacyCredentialKey.Generate(sho, 4, 3);
        var oldProfile = LegacyCredentialKey.Generate(sho, 4, 4);
        var signature = sho.GetScalar();
        return new(auth, oldProfile, signature, signature * RistrettoPoint.BasePoint,
            LegacyCredentialKey.Generate(sho, 4, 2), LegacyCredentialKey.Generate(sho, 6, 6),
            LegacyCredentialKey.Generate(sho, 5, 5), LegacyCredentialKey.Generate(sho, 5, 5),
            CredentialKeyPair.Generate(randomness, CredentialMode.Legacy), EndorsementRootKey.Generate(randomness));
    }

    /// <summary>Returns the public parameters for this server.</summary>
    public ServerPublicParams GetPublicParams() => new(authKey.Public, oldProfileKey.Public, signaturePublicKey,
        ReceiptKey.Public, pniKey.Public, ExpiringProfileKey.Public, authWithPniKey.Public, CredentialKey.PublicKey,
        EndorsementKey.PublicKey);

    /// <summary>Signs a message with the server notary key and fresh randomness.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message) => Sign(message, RandomNumberGenerator.GetBytes(32));

    /// <summary>Signs a message with the server notary key and 32 bytes of randomness.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20200424_Random_ServerSecretParams_Sign"u8, randomness);
        return SchnorrSignature.Sign(signatureKey, signaturePublicKey, message, sho.SqueezeAndRatchet(32));
    }

    /// <summary>Serializes the secret parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        authKey.Write(writer);
        oldProfileKey.Write(writer);
        writer.Write(signatureKey);
        writer.Write(signaturePublicKey);
        ReceiptKey.Write(writer);
        pniKey.Write(writer);
        ExpiringProfileKey.Write(writer);
        authWithPniKey.Write(writer);
        CredentialKey.Write(writer);
        writer.Write(EndorsementKey.Secret);
    });

    /// <summary>Deserializes secret server parameters in libsignal bincode format.</summary>
    public static ServerSecretParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ServerSecretParams(LegacyCredentialKey.Read(ref reader, 4), LegacyCredentialKey.Read(ref reader, 4),
            reader.Scalar(), reader.Point(), LegacyCredentialKey.Read(ref reader, 4), LegacyCredentialKey.Read(ref reader, 6),
            LegacyCredentialKey.Read(ref reader, 5), LegacyCredentialKey.Read(ref reader, 5),
            CredentialKeyPair.Read(ref reader, CredentialMode.Legacy), new(reader.Scalar()));
        reader.Finish();
        return result;
    }
}

/// <summary>Public server parameters used to receive and present credentials and verify notary signatures.</summary>
public sealed partial class ServerPublicParams
{
    private readonly LegacyPublicKey authKey;
    private readonly LegacyPublicKey oldProfileKey;
    private readonly LegacyPublicKey pniKey;
    private readonly LegacyPublicKey authWithPniKey;
    private readonly RistrettoPoint signatureKey;

    internal LegacyPublicKey ReceiptKey { get; }
    internal LegacyPublicKey ExpiringProfileKey { get; }
    internal CredentialPublicKey CredentialKey { get; }
    internal RistrettoPoint EndorsementKey { get; }

    internal ServerPublicParams(LegacyPublicKey authKey, LegacyPublicKey oldProfileKey,
        RistrettoPoint signatureKey, LegacyPublicKey receiptKey, LegacyPublicKey pniKey, LegacyPublicKey expiringProfileKey,
        LegacyPublicKey authWithPniKey, CredentialPublicKey credentialKey, RistrettoPoint endorsementKey)
    {
        this.authKey = authKey;
        this.oldProfileKey = oldProfileKey;
        this.signatureKey = signatureKey;
        this.pniKey = pniKey;
        this.authWithPniKey = authWithPniKey;
        ReceiptKey = receiptKey;
        ExpiringProfileKey = expiringProfileKey;
        CredentialKey = credentialKey;
        EndorsementKey = endorsementKey;
    }

    /// <summary>Verifies a notary signature for the message.</summary>
    public bool VerifySignature(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature) =>
        SchnorrSignature.Verify(signature, signatureKey, message);

    /// <summary>Serializes the public parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        authKey.Write(writer);
        oldProfileKey.Write(writer);
        writer.Write(signatureKey);
        ReceiptKey.Write(writer);
        pniKey.Write(writer);
        ExpiringProfileKey.Write(writer);
        authWithPniKey.Write(writer);
        CredentialKey.Write(writer);
        writer.Write(EndorsementKey);
    });

    /// <summary>Deserializes public server parameters in libsignal bincode format.</summary>
    public static ServerPublicParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ServerPublicParams(LegacyPublicKey.Read(ref reader), LegacyPublicKey.Read(ref reader),
            reader.Point(), LegacyPublicKey.Read(ref reader), LegacyPublicKey.Read(ref reader),
            LegacyPublicKey.Read(ref reader), LegacyPublicKey.Read(ref reader), CredentialPublicKey.Read(ref reader),
            reader.Point());
        reader.Finish();
        return result;
    }
}

internal static class CredentialTime
{
    internal const ulong SecondsPerDay = 86400;

    internal static bool IsDayAligned(ulong seconds) => seconds % SecondsPerDay == 0;

    internal static bool InRedemptionWindow(ulong redemption, ulong current) =>
        redemption >= SecondsPerDay && redemption <= ulong.MaxValue - 2 * SecondsPerDay &&
        current >= redemption - SecondsPerDay && current <= redemption + 2 * SecondsPerDay;
}
