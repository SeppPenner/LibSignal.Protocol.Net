// SPDX-License-Identifier: AGPL-3.0-only
// Port of core/util-jvm/src/main/java/org/signal/core/util/crypto/DeviceNameCipher.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Service.Proto;

namespace LibSignal.Service.Crypto;

/// <summary>Encrypts linked-device display names to the account's ACI identity key.</summary>
public static class DeviceNameCipher
{
    private const int SyntheticIvLength = 16;
    private static readonly byte[] ZeroNonce = new byte[Aes256Ctr32.NonceSize];

    /// <summary>Encrypts and frames a name under a fresh ephemeral key agreement.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> plaintext, PublicKey identity)
    {
        var ephemeral = KeyPair.Generate();
        byte[] secret = ephemeral.PrivateKey.CalculateAgreement(identity);
        try
        {
            Span<byte> iv = stackalloc byte[32];
            ComputeSyntheticIv(secret, plaintext, iv);
            byte[] ciphertext = plaintext.ToArray();
            Transform(secret, iv[..SyntheticIvLength], ciphertext);
            return new DeviceName
            {
                EphemeralPublic = ByteString.CopyFrom(ephemeral.PublicKey.Serialize()),
                SyntheticIv = ByteString.CopyFrom(iv[..SyntheticIvLength]),
                Ciphertext = ByteString.CopyFrom(ciphertext)
            }.ToByteArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>Opens a device name, returning null when its encoding or authentication is invalid.</summary>
    public static byte[]? Decrypt(ReadOnlySpan<byte> serialized, PrivateKey identity)
    {
        try
        {
            var message = DeviceName.Parser.ParseFrom(serialized);
            if (!message.HasEphemeralPublic || !message.HasCiphertext || message.SyntheticIv.Length != SyntheticIvLength)
                return null;

            var ephemeral = PublicKey.Deserialize(message.EphemeralPublic.Span);
            byte[] secret = identity.CalculateAgreement(ephemeral);
            try
            {
                byte[] plaintext = message.Ciphertext.ToByteArray();
                Transform(secret, message.SyntheticIv.Span, plaintext);
                Span<byte> iv = stackalloc byte[32];
                ComputeSyntheticIv(secret, plaintext, iv);
                if (CryptographicOperations.FixedTimeEquals(iv[..SyntheticIvLength], message.SyntheticIv.Span))
                    return plaintext;
                CryptographicOperations.ZeroMemory(plaintext);
                return null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }
        catch (Exception error) when (error is CurveException or InvalidProtocolBufferException)
        {
            return null;
        }
    }

    private static void ComputeSyntheticIv(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> plaintext, Span<byte> output)
    {
        Span<byte> authKey = stackalloc byte[32];
        HMACSHA256.HashData(secret, "auth"u8, authKey);
        HMACSHA256.HashData(authKey, plaintext, output);
        CryptographicOperations.ZeroMemory(authKey);
    }

    private static void Transform(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> syntheticIv, Span<byte> content)
    {
        Span<byte> intermediate = stackalloc byte[32];
        Span<byte> key = stackalloc byte[32];
        HMACSHA256.HashData(secret, "cipher"u8, intermediate);
        HMACSHA256.HashData(intermediate, syntheticIv, key);
        try
        {
            using var ctr = new Aes256Ctr32(key, ZeroNonce, 0);
            ctr.Process(content);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(intermediate);
        }
    }
}
