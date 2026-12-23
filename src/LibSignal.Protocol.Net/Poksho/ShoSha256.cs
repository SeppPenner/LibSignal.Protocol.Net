// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/poksho/src/shosha256.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibSignal.Poksho;

/// <summary>The inner-pad SHA-256 SHO construction.</summary>
public sealed class ShoSha256 : ShoApi
{
    private static readonly byte[] ZeroBlock = new byte[64];

    /// <summary>Initializes the construction with a domain label.</summary>
    public ShoSha256(ReadOnlySpan<byte> label) => AbsorbAndRatchet(label);

    private ShoSha256(ShoSha256 other) : base(other) { }

    /// <inheritdoc/>
    public override ShoSha256 Clone() => new(this);

    /// <summary>Hashes input within a domain to the requested output length.</summary>
    public static byte[] Hash(ReadOnlySpan<byte> label, ReadOnlySpan<byte> input, int outputLength)
    {
        using var sho = new ShoSha256(label);
        sho.AbsorbAndRatchet(input);
        return sho.SqueezeAndRatchet(outputLength);
    }

    /// <inheritdoc/>
    protected override IncrementalHash StartAbsorption(ReadOnlySpan<byte> value)
    {
        var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(ZeroBlock);
        hash.AppendData(value);
        return hash;
    }

    /// <inheritdoc/>
    protected override void FinishAbsorption(IncrementalHash input, Span<byte> value)
    {
        Span<byte> digest = stackalloc byte[32];
        input.GetHashAndReset(digest);
        SHA256.HashData(digest, value);
        CryptographicOperations.ZeroMemory(digest);
    }

    /// <inheritdoc/>
    protected override void HashOutput(ReadOnlySpan<byte> value, ulong counter, byte domain, Span<byte> output)
    {
        Span<byte> input = stackalloc byte[104];
        ZeroBlock.CopyTo(input);
        input[63] = domain;
        value.CopyTo(input.Slice(64, 32));
        BinaryPrimitives.WriteUInt64BigEndian(input[96..], counter);
        SHA256.HashData(input, output);
        CryptographicOperations.ZeroMemory(input);
    }
}
