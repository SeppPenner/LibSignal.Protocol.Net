// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/poksho/src/statement.rs, rust/poksho/src/args.rs and rust/poksho/src/proof.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;

namespace LibSignal.Poksho;

/// <summary>A system of linear equations over Ristretto255 used in a proof of knowledge.</summary>
public sealed class Statement
{
    private sealed record Equation(byte Left, (byte Scalar, byte Point)[] Right);

    private readonly List<Equation> equations = [];
    private readonly List<string> scalarNames = [];
    private readonly List<string> pointNames = ["G"];
    private readonly Dictionary<string, byte> scalarIndices = new(StringComparer.Ordinal);
    private readonly Dictionary<string, byte> pointIndices = new(StringComparer.Ordinal) { ["G"] = 0 };

    /// <summary>Adds an equation of the form left = sum of scalar times point.</summary>
    public void Add(string left, params (string Scalar, string Point)[] right)
    {
        ArgumentException.ThrowIfNullOrEmpty(left);
        ArgumentNullException.ThrowIfNull(right);
        if (right.Length is < 1 or > byte.MaxValue || equations.Count == byte.MaxValue)
            throw new ArgumentException("A statement supports up to 255 equations and 255 terms per equation.", nameof(right));

        var allScalarNames = new HashSet<string>(scalarNames, StringComparer.Ordinal);
        var allPointNames = new HashSet<string>(pointNames, StringComparer.Ordinal) { left };
        foreach (var (scalar, point) in right)
        {
            ArgumentException.ThrowIfNullOrEmpty(scalar);
            ArgumentException.ThrowIfNullOrEmpty(point);
            allScalarNames.Add(scalar);
            allPointNames.Add(point);
        }
        if (allScalarNames.Count > byte.MaxValue || allPointNames.Count > byte.MaxValue)
            throw new ArgumentException("A statement supports up to 255 distinct scalars and 255 distinct points.", nameof(right));

        byte leftIndex = Index(left, pointNames, pointIndices);
        var terms = new (byte, byte)[right.Length];
        for (int i = 0; i < right.Length; i++)
            terms[i] = (Index(right[i].Scalar, scalarNames, scalarIndices), Index(right[i].Point, pointNames, pointIndices));
        equations.Add(new(leftIndex, terms));
    }

    /// <summary>Creates a proof with the specified witness, points, message and 32 bytes of randomness.</summary>
    public byte[] Prove(IReadOnlyDictionary<string, Scalar> scalars, IReadOnlyDictionary<string, RistrettoPoint> points,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> randomness)
    {
        if (randomness.Length != 32)
            throw new ArgumentException("Expected 32 bytes of proof randomness.", nameof(randomness));
        if (equations.Count == 0)
            throw new InvalidOperationException("The statement has no equations.");

        var witness = Bind(scalars, scalarNames, 0);
        var allPoints = BindPoints(points);
        using var sho = StartTranscript(allPoints);
        using var nonceSho = sho.Clone();
        nonceSho.Absorb(randomness);
        Span<byte> scalarBytes = stackalloc byte[Scalar.EncodedSize];
        foreach (var scalar in witness)
        {
            scalar.WriteBytes(scalarBytes);
            nonceSho.Absorb(scalarBytes);
        }
        CryptographicOperations.ZeroMemory(scalarBytes);
        nonceSho.Ratchet();
        nonceSho.AbsorbAndRatchet(message);
        var nonceBytes = nonceSho.SqueezeAndRatchet(64 * witness.Length);
        var nonce = new Scalar[witness.Length];
        for (int i = 0; i < nonce.Length; i++)
            nonce[i] = Scalar.FromBytesModOrderWide(nonceBytes.AsSpan(64 * i, 64));
        CryptographicOperations.ZeroMemory(nonceBytes);

        var challenge = ComputeChallenge(sho, nonce, allPoints, message, null);
        var proof = new byte[Scalar.EncodedSize * (1 + witness.Length)];
        challenge.WriteBytes(proof);
        for (int i = 0; i < witness.Length; i++)
            (nonce[i] + witness[i] * challenge).WriteBytes(proof.AsSpan(Scalar.EncodedSize * (i + 1)));

        if (!Verify(proof, points, message))
            throw new CryptographicException("The generated proof failed verification.");
        return proof;
    }

    /// <summary>Verifies a canonical proof for the points and message.</summary>
    public bool Verify(ReadOnlySpan<byte> proof, IReadOnlyDictionary<string, RistrettoPoint> points, ReadOnlySpan<byte> message)
    {
        if (scalarNames.Count == 0 || proof.Length != Scalar.EncodedSize * (1 + scalarNames.Count) ||
            !Scalar.TryFromCanonicalBytes(proof[..Scalar.EncodedSize], out var challenge))
            return false;

        var response = new Scalar[scalarNames.Count];
        for (int i = 0; i < response.Length; i++)
        {
            if (!Scalar.TryFromCanonicalBytes(proof.Slice(Scalar.EncodedSize * (i + 1), Scalar.EncodedSize), out response[i]))
                return false;
        }

        var allPoints = BindPoints(points);
        using var sho = StartTranscript(allPoints);
        return challenge == ComputeChallenge(sho, response, allPoints, message, challenge);
    }

    internal byte[] Encode()
    {
        var bytes = new List<byte> { (byte)equations.Count };
        foreach (var equation in equations)
        {
            bytes.Add(equation.Left);
            bytes.Add((byte)equation.Right.Length);
            foreach (var (scalar, point) in equation.Right)
            {
                bytes.Add(scalar);
                bytes.Add(point);
            }
        }
        return bytes.ToArray();
    }

    private ShoHmacSha256 StartTranscript(RistrettoPoint[] points)
    {
        var sho = new ShoHmacSha256("POKSHO_Ristretto_SHOHMACSHA256"u8);
        sho.Absorb(Encode());
        Span<byte> encoded = stackalloc byte[RistrettoPoint.EncodedSize];
        foreach (var point in points)
        {
            point.Encode(encoded);
            sho.Absorb(encoded);
        }
        sho.Ratchet();
        return sho;
    }

    private Scalar ComputeChallenge(ShoHmacSha256 sho, Scalar[] scalars, RistrettoPoint[] points,
        ReadOnlySpan<byte> message, Scalar? challenge)
    {
        Span<byte> encoded = stackalloc byte[RistrettoPoint.EncodedSize];
        foreach (var equation in equations)
        {
            int length = equation.Right.Length + (challenge.HasValue ? 1 : 0);
            var terms = new Scalar[length];
            var bases = new RistrettoPoint[length];
            for (int i = 0; i < equation.Right.Length; i++)
            {
                var (scalar, point) = equation.Right[i];
                terms[i] = scalars[scalar];
                bases[i] = points[point];
            }
            if (challenge.HasValue)
            {
                terms[^1] = -challenge.Value;
                bases[^1] = points[equation.Left];
            }
            RistrettoPoint.MultiscalarMultiply(terms, bases).Encode(encoded);
            sho.Absorb(encoded);
        }
        sho.AbsorbAndRatchet(message);
        Span<byte> wide = stackalloc byte[64];
        sho.SqueezeAndRatchet(wide);
        return Scalar.FromBytesModOrderWide(wide);
    }

    private RistrettoPoint[] BindPoints(IReadOnlyDictionary<string, RistrettoPoint> points)
    {
        var result = Bind(points, pointNames, 1);
        result[0] = RistrettoPoint.BasePoint;
        return result;
    }

    private static T[] Bind<T>(IReadOnlyDictionary<string, T> args, List<string> names, int start)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Count != names.Count - start)
            throw new ArgumentException("Wrong number of statement arguments.", nameof(args));

        var output = new T[names.Count];
        for (int i = start; i < names.Count; i++)
        {
            if (!args.TryGetValue(names[i], out var value) || value is null)
                throw new ArgumentException($"Missing statement argument: {names[i]}.", nameof(args));
            output[i] = value;
        }
        return output;
    }

    private static byte Index(string name, List<string> names, Dictionary<string, byte> indices)
    {
        if (indices.TryGetValue(name, out byte index))
            return index;
        index = (byte)names.Count;
        names.Add(name);
        indices.Add(name, index);
        return index;
    }
}
