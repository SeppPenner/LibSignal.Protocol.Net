// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Crypto;
using Envelope = LibSignal.Protocol.Proto.SealedSender.UnidentifiedSenderMessage;

namespace LibSignal.Protocol;

internal static class SealedSenderV1
{
    private const byte Version = 0x11;

    internal static byte[] Encrypt(UnidentifiedSenderMessageContent content, IdentityKeyPair sender, PublicKey recipient,
        RandomNumberGenerator? random)
    {
        KeyPair ephemeral = KeyPair.Generate(random);
        Span<byte> keys = stackalloc byte[96];
        try
        {
            DeriveEphemeralKeys(ephemeral, recipient, receiving: false, keys);
            byte[] encryptedStatic = Aes256CtrHmacSha256.Encrypt(sender.PublicKey.Serialize(), keys[32..64], keys[64..]);
            DeriveStaticKeys(sender, recipient, keys[..32], encryptedStatic, keys);
            var envelope = new Envelope
            {
                EphemeralPublic = ByteString.CopyFrom(ephemeral.PublicKey.Serialize()),
                EncryptedStatic = ByteString.CopyFrom(encryptedStatic),
                EncryptedMessage = ByteString.CopyFrom(
                    Aes256CtrHmacSha256.Encrypt(content.SerializedBytes, keys[32..64], keys[64..])),
            };
            byte[] result = new byte[checked(1 + envelope.CalculateSize())];
            result[0] = Version;
            envelope.WriteTo(result.AsSpan(1));
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    internal static UnidentifiedSenderMessageContent Decrypt(ReadOnlySpan<byte> body, IdentityKeyPair recipient)
    {
        var envelope = SignalProtocolException.Parse(Envelope.Parser, body);
        if (!envelope.HasEphemeralPublic || !envelope.HasEncryptedStatic || !envelope.HasEncryptedMessage)
            throw SignalProtocolException.InvalidProtobuf();
        PublicKey ephemeral = SignalProtocolException.ReadPublicKey(envelope.EphemeralPublic.Span);
        Span<byte> keys = stackalloc byte[96];
        try
        {
            DeriveEphemeralKeys(new KeyPair(recipient.PublicKey, recipient.PrivateKey), ephemeral, receiving: true, keys);
            byte[] senderBytes = DecryptPart(envelope.EncryptedStatic.Span, keys, "message key");
            PublicKey sender = SignalProtocolException.ReadPublicKey(senderBytes);
            DeriveStaticKeys(recipient, sender, keys[..32], envelope.EncryptedStatic.Span, keys);
            var content = UnidentifiedSenderMessageContent.Deserialize(
                DecryptPart(envelope.EncryptedMessage.Span, keys, "message contents"));
            if (!CryptographicOperations.FixedTimeEquals(senderBytes, content.SenderCertificate.Key.Serialize()))
                throw SealedSender.InvalidEnvelope("Sender certificate key does not match message key.");
            return content;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    internal static void DeriveEphemeralKeys(KeyPair local, PublicKey remote, bool receiving, Span<byte> output)
    {
        PublicKey recipient = receiving ? local.PublicKey : remote;
        PublicKey ephemeral = receiving ? remote : local.PublicKey;
        ReadOnlySpan<byte> salt = [.."UnidentifiedDelivery"u8, .. recipient.Serialize(), .. ephemeral.Serialize()];
        DeriveKeys(local.PrivateKey, remote, salt, output);
    }

    internal static void DeriveStaticKeys(IdentityKeyPair local, PublicKey remote, ReadOnlySpan<byte> chain,
        ReadOnlySpan<byte> encryptedStatic, Span<byte> output)
    {
        // The first 32 HKDF bytes are unused for static keys.
        Span<byte> salt = [..chain, .. encryptedStatic];
        try
        {
            DeriveKeys(local.PrivateKey, remote, salt, output);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    private static void DeriveKeys(PrivateKey local, PublicKey remote, ReadOnlySpan<byte> salt, Span<byte> output)
    {
        byte[] agreement = Pqxdh.Agree(local, remote);
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, agreement, output, salt, default);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(agreement);
        }
    }

    private static byte[] DecryptPart(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> keys, string part)
    {
        try
        {
            return Aes256CtrHmacSha256.Decrypt(ciphertext, keys[32..64], keys[64..]);
        }
        catch (CryptographicException exception)
        {
            throw SealedSender.InvalidEnvelope($"Failed to decrypt sealed sender v1 {part}.", exception);
        }
    }
}
