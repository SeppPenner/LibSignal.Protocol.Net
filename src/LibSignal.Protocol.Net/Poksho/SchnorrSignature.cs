// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/poksho/src/sign.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using LibSignal.Crypto.Ristretto;

namespace LibSignal.Poksho;

/// <summary>Creates and verifies the compact Schnorr signatures used by libsignal.</summary>
public static class SchnorrSignature
{
    private static readonly Statement Statement = CreateStatement();

    /// <summary>Signs a message with the supplied key pair and 32 bytes of randomness.</summary>
    public static byte[] Sign(Scalar privateKey, RistrettoPoint publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> randomness) =>
        Statement.Prove(new Dictionary<string, Scalar> { ["private_key"] = privateKey },
            new Dictionary<string, RistrettoPoint> { ["public_key"] = publicKey }, message, randomness);

    /// <summary>Verifies a signature with the supplied public key and message.</summary>
    public static bool Verify(ReadOnlySpan<byte> signature, RistrettoPoint publicKey, ReadOnlySpan<byte> message) =>
        Statement.Verify(signature, new Dictionary<string, RistrettoPoint> { ["public_key"] = publicKey }, message);

    private static Statement CreateStatement()
    {
        var statement = new Statement();
        statement.Add("public_key", ("private_key", "G"));
        return statement;
    }
}
