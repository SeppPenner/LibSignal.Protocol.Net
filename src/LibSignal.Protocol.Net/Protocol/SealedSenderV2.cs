// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto;

namespace LibSignal.Protocol;

internal static class SealedSenderV2
{
    internal const int MessageKeySize = 32;
    internal const int AuthenticationTagSize = 16;
    private static readonly byte[] ZeroNonce = new byte[12];

    internal static KeyPair DeriveEphemeralKey(ReadOnlySpan<byte> messageKey)
    {
        Span<byte> key = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, messageKey, key, default, "Sealed Sender v2: r (2023-08)"u8);
            return KeyPair.FromPrivateKey(PrivateKey.Deserialize(key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static byte[] EncryptContent(ReadOnlySpan<byte> messageKey, ReadOnlySpan<byte> content) =>
        TransformContent(messageKey, content, encrypt: true);

    private static byte[] TransformContent(ReadOnlySpan<byte> messageKey, ReadOnlySpan<byte> input, bool encrypt)
    {
        Span<byte> key = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, messageKey, key, default, "Sealed Sender v2: K"u8);
            return encrypt ? Aes256GcmSiv.Encrypt(input, key, ZeroNonce) : Aes256GcmSiv.Decrypt(input, key, ZeroNonce);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal static void AgreementXor(KeyPair local, PublicKey remote, bool receiving, ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        PublicKey sender = receiving ? remote : local.PublicKey;
        PublicKey recipient = receiving ? local.PublicKey : remote;
        DeriveAgreementKey(local.PrivateKey, remote, [.. sender.Serialize(), .. recipient.Serialize()],
            "Sealed Sender v2: DH"u8, output);
        for (int i = 0; i < MessageKeySize; i++)
            output[i] ^= input[i];
    }

    internal static void ComputeAuthenticationTag(IdentityKeyPair local, PublicKey remote, bool receiving,
        PublicKey ephemeral, ReadOnlySpan<byte> encryptedMessageKey, Span<byte> output)
    {
        PublicKey sender = receiving ? remote : local.PublicKey;
        PublicKey recipient = receiving ? local.PublicKey : remote;
        DeriveAgreementKey(local.PrivateKey, remote,
            [.. ephemeral.Serialize(), .. encryptedMessageKey, .. sender.Serialize(), .. recipient.Serialize()],
            "Sealed Sender v2: DH-sender"u8, output);
    }

    internal static UnidentifiedSenderMessageContent Decrypt(ReadOnlySpan<byte> body, IdentityKeyPair recipient)
    {
        const int prefixSize = SealedSenderV2SentMessage.KeyMaterialSize + SealedSenderV2SentMessage.PublicKeySize;
        if (body.Length < prefixSize)
            throw SignalProtocolException.InvalidProtobuf();

        var encryptedKey = body[..MessageKeySize];
        var tag = body[MessageKeySize..SealedSenderV2SentMessage.KeyMaterialSize];
        var ephemeral = PublicKey.FromDjbPublicKeyBytes(body[SealedSenderV2SentMessage.KeyMaterialSize..prefixSize]);
        Span<byte> messageKey = stackalloc byte[MessageKeySize];
        byte[] plaintext;
        try
        {
            AgreementXor(new KeyPair(recipient.PublicKey, recipient.PrivateKey), ephemeral, receiving: true,
                encryptedKey, messageKey);
            if (!DeriveEphemeralKey(messageKey).PublicKey.Equals(ephemeral))
                throw SealedSender.InvalidEnvelope("Derived ephemeral key did not match key provided in message.");
            try
            {
                plaintext = TransformContent(messageKey, body[prefixSize..], encrypt: false);
            }
            catch (CryptographicException exception)
            {
                throw SealedSender.InvalidEnvelope("Failed to decrypt inner message.", exception);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(messageKey);
        }

        var content = UnidentifiedSenderMessageContent.Deserialize(plaintext);
        Span<byte> expectedTag = stackalloc byte[AuthenticationTagSize];
        ComputeAuthenticationTag(recipient, content.SenderCertificate.Key, receiving: true, ephemeral, encryptedKey,
            expectedTag);
        if (!CryptographicOperations.FixedTimeEquals(tag, expectedTag))
            throw SealedSender.InvalidEnvelope("Sender certificate key does not match authentication tag.");
        return content;
    }

    private static void DeriveAgreementKey(PrivateKey local, PublicKey remote, ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> label, Span<byte> output)
    {
        byte[] agreement = Pqxdh.Agree(local, remote);
        Span<byte> input = stackalloc byte[32 + context.Length];
        try
        {
            agreement.CopyTo(input);
            context.CopyTo(input[32..]);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, input, output, default, label);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(agreement);
        }
    }
}
