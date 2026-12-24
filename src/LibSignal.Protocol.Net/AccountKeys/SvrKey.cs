// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/account-keys/src/lib.rs (libsignal v0.110.0).
// Also follows core/util-jvm/src/main/java/org/signal/core/models/MasterKey.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.AccountKeys;

/// <summary>A 32-byte Secure Value Recovery key, also called the account master key.</summary>
public sealed class SvrKey : IEquatable<SvrKey>
{
    private readonly byte[] key;

    /// <summary>Wraps a raw 32-byte SVR key.</summary>
    public SvrKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
            throw new ArgumentException("Expected a 32-byte SVR key.", nameof(key));
        this.key = key.ToArray();
    }

    /// <summary>Returns a copy of the raw SVR key.</summary>
    public byte[] Serialize() => (byte[])key.Clone();

    /// <summary>Derives the raw registration lock token.</summary>
    public byte[] DeriveRegistrationLock() => Derive("Registration Lock"u8);

    /// <summary>Derives the password used to recover registration.</summary>
    public byte[] DeriveRegistrationRecoveryPassword() => Derive("Registration Recovery"u8);

    /// <summary>Derives the root key used by Storage Service.</summary>
    public byte[] DeriveStorageServiceKey() => Derive("Storage Service Encryption"u8);

    /// <summary>Derives the key used to obscure identifiers in logs.</summary>
    public byte[] DeriveLoggingKey() => Derive("Logging Key"u8);

    /// <inheritdoc/>
    public bool Equals(SvrKey? other) => other is not null && CryptographicOperations.FixedTimeEquals(key, other.key);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is SvrKey other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(key);
        return hash.ToHashCode();
    }

    internal (byte[] CipherKey, byte[] HmacKey) DeriveMfaMetadataKeys() =>
        (Derive("20260831 TOTP Metadata Encryption"u8), Derive("20260831 TOTP Metadata Authentication"u8));

    private byte[] Derive(ReadOnlySpan<byte> label) => HMACSHA256.HashData(key, label);
}
