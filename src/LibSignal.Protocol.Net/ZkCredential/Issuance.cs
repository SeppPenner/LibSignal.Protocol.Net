// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/issuance.rs and rust/zkcredential/src/issuance/blind.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;

namespace LibSignal.ZkCredential;

/// <summary>A credential and the proof that the issuing server signed the requested attributes.</summary>
public sealed class IssuanceProof
{
    internal IssuanceProof(Credential credential, byte[] proof) => (Credential, Proof) = (credential, proof);
    internal Credential Credential { get; }
    internal byte[] Proof { get; }

    /// <summary>Serializes the issuance proof in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes an issuance proof in libsignal bincode format.</summary>
    public static IssuanceProof Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = Read(ref reader);
        reader.Finish();
        return result;
    }

    internal static IssuanceProof Read(ref BincodeReader reader) => new(Credential.Read(ref reader), reader.ByteVector());

    internal void Write(BinaryWriter writer)
    {
        Credential.Write(writer);
        writer.WriteVector(Proof);
    }
}

/// <summary>Builds and verifies issuance proofs over ordered attributes.</summary>
public sealed class IssuanceProofBuilder : IDisposable
{
    private readonly ShoHmacSha256 publicAttributes;
    private readonly List<RistrettoPoint> clear = [RistrettoPoint.Identity];
    private readonly byte[] message;

    /// <summary>Creates a builder for a credential type and an optional authenticated message.</summary>
    public IssuanceProofBuilder(ReadOnlySpan<byte> label, ReadOnlySpan<byte> authenticatedMessage = default)
    {
        publicAttributes = new(label);
        message = authenticatedMessage.ToArray();
    }

    /// <summary>Adds bytes to the aggregate public attribute.</summary>
    public IssuanceProofBuilder AddPublicAttribute(ReadOnlySpan<byte> attribute)
    {
        publicAttributes.AbsorbAndRatchet(attribute);
        return this;
    }

    /// <summary>Adds a 64-bit public attribute in big-endian byte order.</summary>
    public IssuanceProofBuilder AddPublicAttribute(ulong attribute)
    {
        publicAttributes.AbsorbUInt64(attribute);
        return this;
    }

    /// <summary>Adds a two-point attribute to the credential.</summary>
    public IssuanceProofBuilder AddAttribute(AttributePoints attribute)
    {
        CredentialSystem.CheckCount(clear.Count + 2);
        clear.Add(attribute.First);
        clear.Add(attribute.Second);
        return this;
    }

    /// <summary>Issues a credential and its proof using fresh 32-byte randomness.</summary>
    public IssuanceProof Issue(CredentialKeyPair key, ReadOnlySpan<byte> randomness)
    {
        CredentialSystem.CheckCount(clear.Count);
        var attributes = GetClearAttributes();
        using var sho = ShoExtensions.Seeded("Signal_ZKCredential_Issuance_20230410"u8, randomness);
        var credential = key.ComputeCredential(attributes, attributes.Length, sho);
        var proof = MakeStatement(attributes.Length, 0).Prove(ScalarArguments(key, attributes.Length),
            PointArguments(key.PublicKey, attributes, attributes.Length, credential),
            message, sho.SqueezeAndRatchet(32));
        return new(credential, proof);
    }

    /// <summary>Verifies the proof and returns the issued credential.</summary>
    public Credential Receive(CredentialPublicKey key, IssuanceProof proof)
    {
        CredentialSystem.CheckCount(clear.Count);
        var attributes = GetClearAttributes();
        if (!MakeStatement(attributes.Length, 0).Verify(proof.Proof,
            PointArguments(key, attributes, attributes.Length, proof.Credential), message))
            throw new CryptographicException("Invalid credential issuance proof.");
        return proof.Credential;
    }

    /// <summary>Creates a blind issuance builder with the specified ordered blinded points.</summary>
    public BlindedIssuanceProofBuilder WithBlindedAttributes(params BlindedPoint[] attributes)
    {
        ArgumentNullException.ThrowIfNull(attributes);
        if (attributes.Length == 0)
            throw new ArgumentException("Expected at least one blinded point.", nameof(attributes));
        CredentialSystem.CheckCount(clear.Count + attributes.Length);
        return new(GetClearAttributes(), (BlindedPoint[])attributes.Clone(), message);
    }

    /// <inheritdoc/>
    public void Dispose() => publicAttributes.Dispose();

    private RistrettoPoint[] GetClearAttributes()
    {
        var attributes = clear.ToArray();
        using var sho = publicAttributes.Clone();
        attributes[0] = sho.GetPoint();
        return attributes;
    }

    internal static Statement MakeStatement(int clearCount, int blindCount)
    {
        var statement = new Statement();
        statement.Add("C_W", ("w", "G_w"), ("wprime", "G_wprime"));

        var iTerms = new List<(string, string)> { ("x0", "G_x0"), ("x1", "G_x1") };
        for (int i = 0; i < clearCount + blindCount; i++)
            iTerms.Add(($"y{i}", $"G_y{i}"));
        statement.Add("G_V-I", iTerms.ToArray());

        var vTerms = new List<(string, string)>();
        if (blindCount != 0)
            vTerms.Add(("rprime", "Y"));
        vTerms.AddRange([("w", "G_w"), ("x0", "U"), ("x1", "tU")]);
        for (int i = 0; i < clearCount; i++)
            vTerms.Add(($"y{i}", $"M{i}"));
        if (blindCount == 0)
        {
            statement.Add("V", vTerms.ToArray());
            return statement;
        }

        var s1Terms = new List<(string, string)>();
        for (int i = clearCount; i < clearCount + blindCount; i++)
        {
            s1Terms.Add(($"y{i}", $"D1_{i}"));
            vTerms.Add(($"y{i}", $"D2_{i}"));
        }
        s1Terms.Add(("rprime", "G"));
        statement.Add("S1", s1Terms.ToArray());
        statement.Add("S2", vTerms.ToArray());
        return statement;
    }

    internal static Dictionary<string, Scalar> ScalarArguments(CredentialKeyPair key, int totalCount)
    {
        var result = new Dictionary<string, Scalar>(StringComparer.Ordinal)
        {
            ["w"] = key.W, ["wprime"] = key.WPrime, ["x0"] = key.X0, ["x1"] = key.X1,
        };
        for (int i = 0; i < totalCount; i++)
            result.Add($"y{i}", key.Y(i, totalCount));
        return result;
    }

    internal static Dictionary<string, RistrettoPoint> PointArguments(CredentialPublicKey key, RistrettoPoint[] attributes,
        int totalCount, Credential? credential)
    {
        var result = new Dictionary<string, RistrettoPoint>(StringComparer.Ordinal)
        {
            ["C_W"] = key.CW,
            ["G_w"] = CredentialSystem.Gw, ["G_wprime"] = CredentialSystem.GwPrime,
            ["G_V-I"] = CredentialSystem.Gv - key.I(totalCount),
            ["G_x0"] = CredentialSystem.Gx0, ["G_x1"] = CredentialSystem.Gx1,
        };
        for (int i = 0; i < totalCount; i++)
            result.Add($"G_y{i}", CredentialSystem.Gy[i]);
        for (int i = 0; i < attributes.Length; i++)
            result.Add($"M{i}", attributes[i]);
        if (credential is not null)
        {
            result.Add("V", credential.V);
            result.Add("U", credential.U);
            result.Add("tU", credential.T * credential.U);
        }
        return result;
    }
}
