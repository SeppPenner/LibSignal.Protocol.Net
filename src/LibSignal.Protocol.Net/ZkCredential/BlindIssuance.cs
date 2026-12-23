// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/issuance/blind.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;

namespace LibSignal.ZkCredential;

/// <summary>The encrypted form of a blinded point for an issuance request.</summary>
/// <param name="First">The blinded nonce point.</param>
/// <param name="Second">The encrypted attribute point.</param>
public sealed record BlindedPoint(RistrettoPoint First, RistrettoPoint Second)
{
    internal void Write(BinaryWriter writer)
    {
        writer.Write(First);
        writer.Write(Second);
    }

    internal static BlindedPoint Read(ref BincodeReader reader) => new(reader.Point(), reader.Point());
}

/// <summary>A client key pair used to blind attributes and open issued credentials.</summary>
public sealed class BlindingKeyPair
{
    internal BlindingKeyPair(Scalar privateKey)
    {
        PrivateKey = privateKey;
        PublicKey = privateKey * RistrettoPoint.BasePoint;
    }

    /// <summary>The private key used to open blind issuance responses.</summary>
    public Scalar PrivateKey { get; }

    /// <summary>The public key sent in a blind issuance request.</summary>
    public RistrettoPoint PublicKey { get; }

    /// <summary>Draws a blinding key from the given transcript.</summary>
    public static BlindingKeyPair Generate(ShoApi sho) => new(sho.GetScalar());

    /// <summary>Blinds a point and returns the nonce for constructing a request proof.</summary>
    public (BlindedPoint Point, Scalar Nonce) Blind(RistrettoPoint attribute, ShoApi sho)
    {
        var nonce = sho.GetScalar();
        return (new(nonce * RistrettoPoint.BasePoint, nonce * PublicKey + attribute), nonce);
    }
}

/// <summary>A blinded credential and its issuance proof.</summary>
public sealed class BlindedIssuanceProof
{
    internal BlindedIssuanceProof(Scalar t, RistrettoPoint u, RistrettoPoint s1, RistrettoPoint s2, byte[] proof) =>
        (T, U, S1, S2, Proof) = (t, u, s1, s2, proof);

    internal Scalar T { get; }
    internal RistrettoPoint U { get; }
    internal RistrettoPoint S1 { get; }
    internal RistrettoPoint S2 { get; }
    internal byte[] Proof { get; }

    /// <summary>Serializes the blind issuance proof in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes a blind issuance proof in libsignal bincode format.</summary>
    public static BlindedIssuanceProof Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var result = Read(ref reader);
        reader.Finish();
        return result;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(T);
        writer.Write(U);
        writer.Write(S1);
        writer.Write(S2);
        writer.WriteVector(Proof);
    }

    internal static BlindedIssuanceProof Read(ref BincodeReader reader) =>
        new(reader.Scalar(), reader.Point(), reader.Point(), reader.Point(), reader.ByteVector());
}

/// <summary>Issues and verifies credentials with blinded attributes.</summary>
public sealed class BlindedIssuanceProofBuilder
{
    private readonly RistrettoPoint[] clear;
    private readonly BlindedPoint[] blinded;
    private readonly byte[] message;

    internal BlindedIssuanceProofBuilder(RistrettoPoint[] clear, BlindedPoint[] blinded, byte[] message) =>
        (this.clear, this.blinded, this.message) = (clear, blinded, message);

    private int Count => clear.Length + blinded.Length;

    /// <summary>Issues a blinded credential using the client's public key and fresh 32-byte randomness.</summary>
    public BlindedIssuanceProof Issue(CredentialKeyPair key, RistrettoPoint blindingKey, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKCredential_BlindIssuance_20230410"u8, randomness);
        var r = sho.GetScalar();
        var s1 = r * RistrettoPoint.BasePoint;
        var credential = key.ComputeCredential(clear, Count, sho);
        var s2 = r * blindingKey + credential.V;
        for (int i = 0; i < blinded.Length; i++)
        {
            var coefficient = key.Y(i + clear.Length, Count);
            s1 += coefficient * blinded[i].First;
            s2 += coefficient * blinded[i].Second;
        }

        var scalars = IssuanceProofBuilder.ScalarArguments(key, Count);
        scalars.Add("rprime", r);
        var proof = IssuanceProofBuilder.MakeStatement(clear.Length, blinded.Length).Prove(scalars,
            PointArguments(key.PublicKey, blindingKey, credential.T, credential.U, s1, s2), message,
            sho.SqueezeAndRatchet(32));
        return new(credential.T, credential.U, s1, s2, proof);
    }

    /// <summary>Verifies an issuance proof and opens the credential with the client's blinding key.</summary>
    public Credential Receive(CredentialPublicKey key, BlindingKeyPair blindingKey, BlindedIssuanceProof proof)
    {
        var points = PointArguments(key, blindingKey.PublicKey, proof.T, proof.U, proof.S1, proof.S2);
        if (!IssuanceProofBuilder.MakeStatement(clear.Length, blinded.Length).Verify(proof.Proof, points, message))
            throw new CryptographicException("Invalid blind credential issuance proof.");
        return new(proof.T, proof.U, proof.S2 - blindingKey.PrivateKey * proof.S1);
    }

    private Dictionary<string, RistrettoPoint> PointArguments(CredentialPublicKey key, RistrettoPoint blindingKey,
        Scalar t, RistrettoPoint u, RistrettoPoint s1, RistrettoPoint s2)
    {
        var points = IssuanceProofBuilder.PointArguments(key, clear, Count, null);
        for (int i = 0; i < blinded.Length; i++)
        {
            int index = i + clear.Length;
            points.Add($"D1_{index}", blinded[i].First);
            points.Add($"D2_{index}", blinded[i].Second);
        }
        points.Add("S1", s1);
        points.Add("S2", s2);
        points.Add("U", u);
        points.Add("tU", t * u);
        points.Add("Y", blindingKey);
        return points;
    }
}
