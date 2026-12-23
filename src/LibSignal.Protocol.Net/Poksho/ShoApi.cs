// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/poksho/src/shoapi.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Poksho;

/// <summary>A stateful hash with explicit absorption, ratcheting, and variable-length output.</summary>
public abstract class ShoApi : IDisposable
{
    private readonly byte[] chainingValue;
    private IncrementalHash? absorption;
    private bool disposed;

    /// <summary>Initializes an empty chaining value.</summary>
    protected ShoApi() => chainingValue = new byte[32];

    /// <summary>Copies the chaining value and any in-progress absorption.</summary>
    protected ShoApi(ShoApi other)
    {
        ObjectDisposedException.ThrowIf(other.disposed, other);
        chainingValue = (byte[])other.chainingValue.Clone();
        absorption = other.absorption?.Clone();
    }

    /// <summary>Absorbs bytes into the current input block.</summary>
    public void Absorb(ReadOnlySpan<byte> input)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        absorption ??= StartAbsorption(chainingValue);
        absorption.AppendData(input);
    }

    /// <summary>Commits absorbed bytes to the chaining value.</summary>
    public void Ratchet()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (absorption is null)
            return;
        FinishAbsorption(absorption, chainingValue);
        absorption.Dispose();
        absorption = null;
    }

    /// <summary>Absorbs bytes and commits them to the chaining value.</summary>
    public void AbsorbAndRatchet(ReadOnlySpan<byte> input)
    {
        Absorb(input);
        Ratchet();
    }

    /// <summary>Squeezes the requested number of bytes and advances the state.</summary>
    public byte[] SqueezeAndRatchet(int length)
    {
        var output = new byte[length];
        SqueezeAndRatchet(output);
        return output;
    }

    /// <summary>Fills the output buffer and advances the state.</summary>
    public void SqueezeAndRatchet(Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (absorption is not null)
            throw new InvalidOperationException("Ratchet the absorbed input before squeezing.");

        ulong length = (ulong)output.Length;
        Span<byte> block = stackalloc byte[32];
        ulong index = 0;
        while (!output.IsEmpty)
        {
            HashOutput(chainingValue, index++, 1, block);
            int count = Math.Min(block.Length, output.Length);
            block[..count].CopyTo(output);
            output = output[count..];
        }
        HashOutput(chainingValue, length, 2, block);
        block.CopyTo(chainingValue);
        CryptographicOperations.ZeroMemory(block);
    }

    /// <summary>Returns a copy of the current state.</summary>
    public abstract ShoApi Clone();

    /// <summary>Releases the hash state and clears the chaining value.</summary>
    public void Dispose()
    {
        if (disposed)
            return;
        absorption?.Dispose();
        absorption = null;
        CryptographicOperations.ZeroMemory(chainingValue);
        disposed = true;
        GC.SuppressFinalize(this);
    }

    /// <summary>Starts an absorption hash for the current chaining value.</summary>
    protected abstract IncrementalHash StartAbsorption(ReadOnlySpan<byte> value);

    /// <summary>Finishes an absorption hash and writes the next chaining value.</summary>
    protected abstract void FinishAbsorption(IncrementalHash input, Span<byte> value);

    /// <summary>Hashes a block index or total output length with the specified domain byte.</summary>
    protected abstract void HashOutput(ReadOnlySpan<byte> value, ulong counter, byte domain, Span<byte> output);
}
