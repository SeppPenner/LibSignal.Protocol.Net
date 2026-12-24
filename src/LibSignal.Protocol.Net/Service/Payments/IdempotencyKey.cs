// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/subscriptions/IdempotencyKey.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Service.Payments;

/// <summary>Identifies one subscription change across retries.</summary>
public sealed record IdempotencyKey
{
    private readonly string encoded;

    /// <summary>Creates a key from the 16 bytes saved for a subscription change.</summary>
    public IdempotencyKey(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 16)
            throw new ArgumentException("Expected a 16-byte subscription idempotency key.", nameof(bytes));
        encoded = Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Generates a key for a new subscription change.</summary>
    public static IdempotencyKey Generate() => new(RandomNumberGenerator.GetBytes(16));

    /// <summary>Returns the padded URL-safe base64 form for the subscription API.</summary>
    public string Serialize() => encoded;

    /// <summary>Returns the key bytes for persistence.</summary>
    public byte[] ToByteArray() => Convert.FromBase64String(encoded.Replace('-', '+').Replace('_', '/'));
}
