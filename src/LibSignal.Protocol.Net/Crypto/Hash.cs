// Copyright 2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/crypto/src/hash.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Crypto;

/// <summary>Creates incremental digests and message authentication codes by Signal algorithm name.</summary>
public static class Hash
{
    /// <summary>Creates a SHA-1, SHA-256 or SHA-512 digest.</summary>
    public static IncrementalHash CreateDigest(string algorithm) => IncrementalHash.CreateHash(algorithm switch
    {
        "SHA-1" or "SHA1" or "Sha1" => HashAlgorithmName.SHA1,
        "SHA-256" or "SHA256" or "Sha256" => HashAlgorithmName.SHA256,
        "SHA-512" or "SHA512" or "Sha512" => HashAlgorithmName.SHA512,
        _ => throw new ArgumentException($"Unknown digest algorithm {algorithm}.", nameof(algorithm)),
    });

    /// <summary>Creates an HMAC-SHA-1 or HMAC-SHA-256 authenticator.</summary>
    public static IncrementalHash CreateMac(string algorithm, ReadOnlySpan<byte> key) =>
        IncrementalHash.CreateHMAC(algorithm switch
        {
            "HMACSha1" or "HmacSha1" => HashAlgorithmName.SHA1,
            "HMACSha256" or "HmacSha256" => HashAlgorithmName.SHA256,
            _ => throw new ArgumentException($"Unknown MAC algorithm {algorithm}.", nameof(algorithm)),
        }, key);
}
