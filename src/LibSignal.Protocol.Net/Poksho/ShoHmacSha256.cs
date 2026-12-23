// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/poksho/src/shohmacsha256.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace LibSignal.Poksho;

/// <summary>The HMAC-SHA-256 SHO construction used by libsignal proofs and credentials.</summary>
public sealed class ShoHmacSha256 : ShoApi
{
    /// <summary>Initializes the construction with a domain label.</summary>
    public ShoHmacSha256(ReadOnlySpan<byte> label) => AbsorbAndRatchet(label);

    private ShoHmacSha256(ShoHmacSha256 other) : base(other) { }

    /// <inheritdoc/>
    public override ShoHmacSha256 Clone() => new(this);

    /// <summary>Hashes input within a domain to the requested output length.</summary>
    public static byte[] Hash(ReadOnlySpan<byte> label, ReadOnlySpan<byte> input, int outputLength)
    {
        using var sho = new ShoHmacSha256(label);
        sho.AbsorbAndRatchet(input);
        return sho.SqueezeAndRatchet(outputLength);
    }

    /// <inheritdoc/>
    protected override IncrementalHash StartAbsorption(ReadOnlySpan<byte> value) =>
        IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, value);

    /// <inheritdoc/>
    protected override void FinishAbsorption(IncrementalHash input, Span<byte> value)
    {
        input.AppendData([0]);
        input.GetHashAndReset(value);
    }

    /// <inheritdoc/>
    protected override void HashOutput(ReadOnlySpan<byte> value, ulong counter, byte domain, Span<byte> output)
    {
        Span<byte> input = stackalloc byte[9];
        BinaryPrimitives.WriteUInt64BigEndian(input, counter);
        input[8] = domain;
        HMACSHA256.HashData(value, input, output);
    }
}
