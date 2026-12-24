// Copyright 2024-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/crypto/PrimaryProvisioningCipher.kt
// and SecondaryProvisioningCipher.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Provisioning;
using LibSignal.Service.Proto.Provisioning;
using LibSignal.Service.Proto.Registration;

namespace LibSignal.Service.Crypto;

/// <summary>Encrypts typed provisioning messages to a secondary device's legacy provisioning key.</summary>
public static class PrimaryProvisioningCipher
{
    /// <summary>Encrypts a device linking message to the secondary public key.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> publicKey, ProvisionMessage message) =>
        ProvisioningCipherV1.Encrypt(publicKey, message.ToByteArray());

    /// <summary>Encrypts a registration provisioning message to the secondary public key.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> publicKey, RegistrationProvisionMessage message) =>
        ProvisioningCipherV1.Encrypt(publicKey, message.ToByteArray());
}

/// <summary>Decodes typed provisioning messages received by a secondary device.</summary>
public sealed class SecondaryProvisioningCipher
{
    private readonly ProvisioningCipherV1 state = ProvisioningCipherV1.Generate();

    private SecondaryProvisioningCipher() { }

    /// <summary>Generates fresh secondary provisioning state.</summary>
    public static SecondaryProvisioningCipher Generate() => new();

    /// <summary>Returns the public key for the secondary device's QR code.</summary>
    public byte[] GetPublicKey() => state.GetPublicKey();

    /// <summary>Authenticates and parses a device linking envelope.</summary>
    public ProvisionMessage DecryptProvisionEnvelope(ReadOnlySpan<byte> envelope) =>
        ProvisionMessage.Parser.ParseFrom(state.Decrypt(envelope));

    /// <summary>Authenticates and parses a registration provisioning envelope.</summary>
    public RegistrationProvisionMessage DecryptRegistrationProvisionEnvelope(ReadOnlySpan<byte> envelope) =>
        RegistrationProvisionMessage.Parser.ParseFrom(state.Decrypt(envelope));
}
