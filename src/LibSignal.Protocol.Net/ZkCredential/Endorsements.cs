// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/endorsements.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;

namespace LibSignal.ZkCredential;

/// <summary>A root key from which the server derives endorsement keys.</summary>
public sealed class EndorsementRootKey
{
    internal EndorsementRootKey(Scalar secret)
    {
        Secret = secret;
        PublicKey = secret * RistrettoPoint.BasePoint;
    }

    internal Scalar Secret { get; }

    /// <summary>The root public key used to derive endorsement verification keys.</summary>
    public RistrettoPoint PublicKey { get; }

    /// <summary>Derives an endorsement root key from 32 bytes of randomness.</summary>
    public static EndorsementRootKey Generate(ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKCredential_Endorsements_ServerRootKeyPair_generate_20240207"u8, randomness);
        return new(sho.GetScalar());
    }

    /// <summary>Derives the server's endorsement key using a domain-separated tag transcript.</summary>
    public EndorsementDerivedKey Derive(ShoApi tagInfo)
    {
        var tag = tagInfo.GetScalar();
        return new((Secret + tag).Invert(), PublicKey + tag * RistrettoPoint.BasePoint);
    }

    /// <summary>Derives a public endorsement key using the same tag transcript as the server.</summary>
    public static RistrettoPoint DerivePublicKey(RistrettoPoint publicKey, ShoApi tagInfo) =>
        publicKey + tagInfo.GetScalar() * RistrettoPoint.BasePoint;
}

/// <summary>A derived server key used to issue endorsements and verify endorsement tokens.</summary>
public sealed class EndorsementDerivedKey
{
    internal EndorsementDerivedKey(Scalar secret, RistrettoPoint publicKey) => (Secret, PublicKey) = (secret, publicKey);
    internal Scalar Secret { get; }

    /// <summary>The derived key that clients use to verify batch issuance.</summary>
    public RistrettoPoint PublicKey { get; }

    /// <summary>Verifies a token for the specified unencrypted attribute point.</summary>
    public bool Verify(RistrettoPoint point, ReadOnlySpan<byte> token) =>
        CryptographicOperations.FixedTimeEquals(token, Endorsement.HashPoint(Secret * point));

    internal void Write(BinaryWriter writer)
    {
        writer.Write(Secret);
        writer.Write(PublicKey);
    }

    internal static EndorsementDerivedKey Read(ref BincodeReader reader) => new(reader.Scalar(), reader.Point());
}

/// <summary>An endorsement of a hidden point or the sum of several hidden points.</summary>
public sealed class Endorsement
{
    internal Endorsement(RistrettoPoint point) => Point = point;

    internal RistrettoPoint Point { get; }

    /// <summary>The identity for combining endorsements.</summary>
    public static Endorsement Identity { get; } = new(RistrettoPoint.Identity);

    /// <summary>Combines endorsements issued by the same server key on points blinded by the same client key.</summary>
    public static Endorsement Combine(IEnumerable<Endorsement> endorsements)
    {
        var sum = RistrettoPoint.Identity;
        foreach (var endorsement in endorsements)
            sum += endorsement.Point;
        return new(sum);
    }

    /// <summary>Removes an endorsement from a combined endorsement.</summary>
    public Endorsement Remove(Endorsement other) => new(Point - other.Point);

    /// <summary>Uses the inverse of the client blinding scalar to generate a 16-byte token.</summary>
    public byte[] ToToken(Scalar inverseBlindingScalar) => HashPoint(inverseBlindingScalar * Point);

    /// <summary>Returns the canonical 32-byte encoding of the endorsement point.</summary>
    public byte[] Serialize() => Point.Encode();

    /// <summary>Reads an endorsement from its canonical point encoding.</summary>
    public static Endorsement Deserialize(ReadOnlySpan<byte> bytes) => new(RistrettoPoint.Decode(bytes));

    internal static byte[] HashPoint(RistrettoPoint point)
    {
        Span<byte> encoded = stackalloc byte[32];
        Span<byte> digest = stackalloc byte[32];
        point.Encode(encoded);
        SHA256.HashData(encoded, digest);
        return digest[..16].ToArray();
    }
}

/// <summary>A batch of endorsements together with the proof of issuance.</summary>
public sealed class EndorsementResponse
{
    private static readonly Statement ProofStatement = MakeStatement();
    private readonly byte[][] encodedPoints;
    private readonly byte[] proof;

    private EndorsementResponse(byte[][] encodedPoints, byte[] proof) =>
        (this.encodedPoints, this.proof) = (encodedPoints, proof);

    /// <summary>The number of endorsements in the batch.</summary>
    public int Count => encodedPoints.Length;

    /// <summary>Issues one endorsement per point in order, and proves the batch using fresh randomness.</summary>
    public static EndorsementResponse Issue(ReadOnlySpan<RistrettoPoint> points, EndorsementDerivedKey key,
        ReadOnlySpan<byte> randomness)
    {
        if (points.IsEmpty)
            throw new ArgumentException("Expected at least one point to endorse.", nameof(points));
        var encoded = new byte[points.Length][];
        for (int i = 0; i < points.Length; i++)
            encoded[i] = (key.Secret * points[i]).Encode();

        var weights = ComputeWeights(key.PublicKey, points, encoded);
        var sum = points[0] + RistrettoPoint.MultiscalarMultiply(weights, points[1..]);
        var proof = ProofStatement.Prove(new Dictionary<string, Scalar> { ["sk_prime"] = key.Secret },
            ProofPoints(sum, key.Secret * sum, key.PublicKey), [], randomness);
        return new(encoded, proof);
    }

    /// <summary>Verifies the batch and returns its endorsements in issuance order.</summary>
    public Endorsement[] Receive(ReadOnlySpan<RistrettoPoint> points, RistrettoPoint derivedPublicKey)
    {
        if (points.IsEmpty || points.Length != Count)
            throw new CryptographicException("Wrong number of points for this endorsement batch.");

        var weights = ComputeWeights(derivedPublicKey, points, encodedPoints);
        var received = new RistrettoPoint[points.Length];
        for (int i = 0; i < received.Length; i++)
        {
            if (!RistrettoPoint.TryDecode(encodedPoints[i], out var point))
                throw new CryptographicException("Invalid compressed endorsement point.");
            received[i] = point;
        }
        var sumE = points[0] + RistrettoPoint.MultiscalarMultiply(weights, points[1..]);
        var sumR = received[0] + RistrettoPoint.MultiscalarMultiply(weights, received.AsSpan(1));
        if (!ProofStatement.Verify(proof, ProofPoints(sumE, sumR, derivedPublicKey), []))
            throw new CryptographicException("Invalid endorsement issuance proof.");

        var endorsements = new Endorsement[received.Length];
        for (int i = 0; i < received.Length; i++)
            endorsements[i] = new(received[i]);
        return endorsements;
    }

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes the response in libsignal bincode format.</summary>
    public static EndorsementResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var response = Read(ref reader);
        reader.Finish();
        return response;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write((ulong)Count);
        foreach (var bytes in encodedPoints)
            writer.Write(bytes);
        writer.WriteVector(proof);
    }

    internal static EndorsementResponse Read(ref BincodeReader reader)
    {
        int count = reader.Length(RistrettoPoint.EncodedSize);
        var points = new byte[count][];
        for (int i = 0; i < points.Length; i++)
            points[i] = reader.Take(RistrettoPoint.EncodedSize).ToArray();
        return new(points, reader.ByteVector());
    }

    private static Scalar[] ComputeWeights(RistrettoPoint key, ReadOnlySpan<RistrettoPoint> inputs, byte[][] outputs)
    {
        using var sho = new ShoHmacSha256("Signal_ZKCredential_Endorsements_EndorsementResponse_ProofWeights_20240207"u8);
        Span<byte> buffer = stackalloc byte[RistrettoPoint.EncodedSize];
        key.Encode(buffer);
        sho.Absorb(buffer);
        foreach (var point in inputs)
        {
            (point + point).Encode(buffer);
            sho.Absorb(buffer);
        }
        foreach (var bytes in outputs)
            sho.Absorb(bytes);
        sho.Ratchet();

        var weights = new Scalar[inputs.Length - 1];
        var bytesForWeights = sho.SqueezeAndRatchet(weights.Length * 16);
        buffer.Clear();
        for (int i = 0; i < weights.Length; i++)
        {
            bytesForWeights.AsSpan(i * 16, 16).CopyTo(buffer);
            buffer[15] &= 0x7f;
            weights[i] = Scalar.FromBytesModOrder(buffer);
        }
        return weights;
    }

    private static Statement MakeStatement()
    {
        var statement = new Statement();
        statement.Add("weighted_sum(R)", ("sk_prime", "weighted_sum(E)"));
        statement.Add("G", ("sk_prime", "PK_prime"));
        return statement;
    }

    private static Dictionary<string, RistrettoPoint> ProofPoints(RistrettoPoint sumE, RistrettoPoint sumR, RistrettoPoint key) =>
        new() { ["weighted_sum(E)"] = sumE, ["weighted_sum(R)"] = sumR, ["PK_prime"] = key };
}
