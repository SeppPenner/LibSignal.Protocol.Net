// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/hsm_enclave.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using LibSignal.Attest.Noise;

namespace LibSignal.Attest;

/// <summary>Establishes an enclave channel to a pinned HSM key and trusted code measurement.</summary>
public sealed class HsmEnclaveClient : IDisposable
{
    private const int CodeHashSize = 32;
    private readonly NoiseHandshake handshake;
    private readonly byte[] trustedCodeHashes;
    private readonly byte[] initialRequest;

    /// <summary>Creates a Noise initiator using the pinned HSM key and ordered accepted code hashes.</summary>
    public HsmEnclaveClient(ReadOnlySpan<byte> trustedPublicKey, IReadOnlyList<ReadOnlyMemory<byte>> codeHashes)
    {
        ArgumentNullException.ThrowIfNull(codeHashes);
        if (codeHashes.Count == 0 || codeHashes.Count > (ClientConnection.MaxPacketSize - 48) / CodeHashSize)
            throw new ArgumentException("An HSM handshake requires at least one code hash and must fit one Noise packet.", nameof(codeHashes));

        trustedCodeHashes = new byte[codeHashes.Count * CodeHashSize];
        for (int i = 0; i < codeHashes.Count; i++)
        {
            if (codeHashes[i].Length != CodeHashSize)
                throw new ArgumentException("HSM code hashes must be 32 bytes.", nameof(codeHashes));
            codeHashes[i].Span.CopyTo(trustedCodeHashes.AsSpan(i * CodeHashSize));
        }

        handshake = new NoiseHandshake(NoisePattern.Nk, initiator: true, trustedPublicKey);
        try
        {
            initialRequest = handshake.Write(trustedCodeHashes);
        }
        catch
        {
            handshake.Dispose();
            throw;
        }
    }

    /// <summary>Returns the first Noise packet to send to the HSM.</summary>
    public byte[] GetInitialRequest() => (byte[])initialRequest.Clone();

    /// <summary>Authenticates the HSM response and returns the established connection.</summary>
    public ClientConnection Complete(ReadOnlySpan<byte> response)
    {
        try
        {
            byte[] codeHash = handshake.Read(response);
            if (codeHash.Length == CodeHashSize)
            {
                for (int i = 0; i < trustedCodeHashes.Length; i += CodeHashSize)
                {
                    if (CryptographicOperations.FixedTimeEquals(codeHash, trustedCodeHashes.AsSpan(i, CodeHashSize)))
                        return handshake.Complete();
                }
            }
            throw new CryptographicException("The HSM selected an untrusted code hash.");
        }
        finally
        {
            handshake.Dispose();
        }
    }

    /// <summary>Releases handshake state if the connection attempt is abandoned.</summary>
    public void Dispose() => handshake.Dispose();
}
