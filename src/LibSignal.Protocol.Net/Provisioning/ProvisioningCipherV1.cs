// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/provisioning/src/v1.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Provisioning.Proto;

namespace LibSignal.Provisioning;

/// <summary>Holds the secondary device's X25519 state for provisioning v1.</summary>
public sealed class ProvisioningCipherV1
{
    private const byte BodyVersion = 1;
    private const int PublicKeySize = 33;
    private const int IvSize = 16;
    private const int TagSize = 32;
    private const int HeaderSize = 1 + IvSize;
    private readonly PrivateKey privateKey;

    internal ProvisioningCipherV1(PrivateKey privateKey) => this.privateKey = privateKey;

    /// <summary>Generates fresh secondary device receive state.</summary>
    public static ProvisioningCipherV1 Generate() => new(PrivateKey.Generate());

    /// <summary>Returns the typed X25519 public key for the secondary device's QR code.</summary>
    public byte[] GetPublicKey() => privateKey.GetPublicKey().Serialize();

    /// <summary>Encrypts a serialized provisioning message to the secondary device's public key.</summary>
    public static byte[] Encrypt(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message) =>
        Encrypt(PrivateKey.Generate(), publicKey, RandomNumberGenerator.GetBytes(IvSize), message);

    internal static byte[] Encrypt(PrivateKey ephemeral, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> message)
    {
        byte[] keys = DeriveKeys(ephemeral, ParsePublicKey(publicKey));
        try
        {
            using Aes aes = Aes.Create();
            aes.SetKey(keys.AsSpan(0, 32));
            int ciphertextSize = aes.GetCiphertextLengthCbc(message.Length, PaddingMode.PKCS7);
            byte[] body = new byte[HeaderSize + ciphertextSize + TagSize];
            body[0] = BodyVersion;
            iv.CopyTo(body.AsSpan(1));
            aes.EncryptCbc(message, iv, body.AsSpan(HeaderSize, ciphertextSize), PaddingMode.PKCS7);
            HMACSHA256.HashData(keys.AsSpan(32), body.AsSpan(0, body.Length - TagSize), body.AsSpan(^TagSize));
            return new ProvisionEnvelope
            {
                PublicKey = ByteString.CopyFrom(ephemeral.GetPublicKey().Serialize()),
                Body = ByteString.CopyFrom(body),
            }.ToByteArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    /// <summary>Authenticates and decrypts a serialized v1 provisioning envelope.</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> envelope)
    {
        ProvisionEnvelope value = ProvisioningException.ParseEnvelope(envelope);
        if (value.PublicKey.Length != PublicKeySize)
            throw new ProvisioningException(ProvisioningError.MalformedPublicKey);

        ReadOnlySpan<byte> body = value.Body.Span;
        if (body.Length < HeaderSize + TagSize)
            throw new ProvisioningException(ProvisioningError.MalformedBody);
        if (body[0] != BodyVersion)
            throw new ProvisioningException(ProvisioningError.InvalidBodyVersion);

        byte[] keys = DeriveKeys(privateKey, ParsePublicKey(value.PublicKey.Span));
        try
        {
            Span<byte> tag = stackalloc byte[TagSize];
            HMACSHA256.HashData(keys.AsSpan(32), body[..^TagSize], tag);
            if (!CryptographicOperations.FixedTimeEquals(tag, body[^TagSize..]))
                throw new ProvisioningException(ProvisioningError.InvalidMac);

            using Aes aes = Aes.Create();
            aes.SetKey(keys.AsSpan(0, 32));
            try
            {
                return aes.DecryptCbc(body[HeaderSize..^TagSize], body[1..HeaderSize], PaddingMode.PKCS7);
            }
            catch (CryptographicException error)
            {
                throw new ProvisioningException(ProvisioningError.InvalidPadding, error);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    private static PublicKey ParsePublicKey(ReadOnlySpan<byte> value)
    {
        if (value.Length != PublicKeySize)
            throw new ProvisioningException(ProvisioningError.MalformedPublicKey);
        if (value[0] != (byte)CurveKeyType.Djb)
            throw new ProvisioningException(ProvisioningError.InvalidPublicKeyVersion);
        return PublicKey.Deserialize(value);
    }

    private static byte[] DeriveKeys(PrivateKey privateKey, PublicKey publicKey)
    {
        byte[] secret;
        try
        {
            secret = privateKey.CalculateAgreement(publicKey);
        }
        catch (CurveException error) when (error.Error == CurveError.InvalidKeyAgreement)
        {
            throw new ProvisioningException(ProvisioningError.NonContributoryKey, error);
        }

        try
        {
            byte[] keys = new byte[64];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, keys, default, "TextSecure Provisioning Message"u8);
            return keys;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }
}
