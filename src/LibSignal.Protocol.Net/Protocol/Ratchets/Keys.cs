// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/ratchet/keys.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using Chain = LibSignal.Protocol.Proto.Storage.SessionStructure.Types.Chain;

namespace LibSignal.Protocol;

internal sealed record ChainKey(byte[] Key, uint Index)
{
    internal static ChainKey FromStorage(Chain chain) => new(SessionState.ChainKeyBytes(chain), chain.ChainKey.Index);

    internal Chain.Types.ChainKey ToStorage() => new() { Key = ByteString.CopyFrom(Key), Index = Index };

    internal ChainKey Advance()
    {
        if (Index == uint.MaxValue)
            throw SessionState.Invalid("Ratchet counter exhausted.");
        return new(HMACSHA256.HashData(Key.AsSpan(), [2]), Index + 1);
    }

    internal Chain.Types.MessageKey CreateMessageKey() =>
        new() { Index = Index, Seed = ByteString.CopyFrom(HMACSHA256.HashData(Key.AsSpan(), [1])) };
}

internal sealed record MessageKeys(byte[] CipherKey, byte[] MacKey, byte[] Iv)
{
    internal static MessageKeys Generate(Chain.Types.MessageKey messageKey, byte[]? pqKey)
    {
        if (!messageKey.Seed.IsEmpty)
        {
            Span<byte> expanded = stackalloc byte[80];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, messageKey.Seed.Span, expanded, pqKey, "WhisperMessageKeys"u8);
            var keys = new MessageKeys(expanded[..32].ToArray(), expanded[32..64].ToArray(), expanded[64..].ToArray());
            CryptographicOperations.ZeroMemory(expanded);
            return keys;
        }

        if (pqKey is not null || messageKey.CipherKey.Length != 32 || messageKey.MacKey.Length != 32 || messageKey.Iv.Length != 16)
            throw SessionState.Invalid("Invalid stored message keys.");
        return new(messageKey.CipherKey.ToByteArray(), messageKey.MacKey.ToByteArray(), messageKey.Iv.ToByteArray());
    }
}

internal static class RootKey
{
    internal static (byte[] RootKey, ChainKey ChainKey) CreateChain(ReadOnlySpan<byte> root, PublicKey remote, PrivateKey local)
    {
        byte[] secret = Pqxdh.Agree(local, remote);
        Span<byte> expanded = stackalloc byte[64];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, expanded, root, "WhisperRatchet"u8);
        var result = (expanded[..32].ToArray(), new ChainKey(expanded[32..].ToArray(), 0));
        CryptographicOperations.ZeroMemory(expanded);
        CryptographicOperations.ZeroMemory(secret);
        return result;
    }
}
