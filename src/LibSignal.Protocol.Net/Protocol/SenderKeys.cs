// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sender_keys.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;
using SenderChain = LibSignal.Protocol.Proto.Storage.SenderKeyStateStructure.Types.SenderChainKey;
using SenderMessage = LibSignal.Protocol.Proto.Storage.SenderKeyStateStructure.Types.SenderMessageKey;

namespace LibSignal.Protocol;

internal static class SenderKeys
{
    internal static SenderKeyStateStructure? Find(SenderKeyRecord record, uint id)
    {
        foreach (var state in record.Structure.SenderKeyStates)
        {
            if (state.ChainId == id)
                return state;
        }
        return null;
    }

    internal static uint Version(SenderKeyStateStructure state) =>
        state.MessageVersion == 0 ? MessageEncoding.SenderKeyVersion : state.MessageVersion;

    internal static void Add(SenderKeyRecord record, byte version, uint id, uint iteration,
        ReadOnlySpan<byte> key, PublicKey signingKey, PrivateKey? signingSecret)
    {
        var states = record.Structure.SenderKeyStates;
        SenderKeyStateStructure? existing = null;
        for (int i = 0; i < states.Count;)
        {
            var candidate = states[i];
            if (candidate.ChainId != id)
            {
                i++;
                continue;
            }

            if (existing is null && candidate.SenderSigningKey is { } stored)
            {
                try
                {
                    if (PublicKey.Deserialize(stored.Public.Span).Equals(signingKey))
                        existing = candidate;
                }
                catch (CurveException)
                {
                    // A corrupt signing key cannot identify an existing sender chain.
                }
            }
            states.RemoveAt(i);
        }

        var added = existing ?? new SenderKeyStateStructure
        {
            MessageVersion = version,
            ChainId = id,
            SenderChainKey = new SenderChain { Iteration = iteration, Seed = ByteString.CopyFrom(key) },
            SenderSigningKey = new SenderKeyStateStructure.Types.SenderSigningKey
            {
                Public = ByteString.CopyFrom(signingKey.Serialize()),
                Private = signingSecret is null ? ByteString.Empty : ByteString.CopyFrom(signingSecret.Serialize()),
            },
        };
        while (states.Count >= ProtocolLimits.MaxSenderKeyStates)
            states.RemoveAt(states.Count - 1);
        states.Insert(0, added);
    }

    internal static SenderMessage MessageKey(SenderChain chain) => new()
    {
        Iteration = chain.Iteration,
        Seed = ByteString.CopyFrom(HMACSHA256.HashData(chain.Seed.Span, [1])),
    };

    internal static SenderChain Advance(SenderChain chain)
    {
        if (chain.Iteration == uint.MaxValue)
            throw new SignalProtocolException(SignalProtocolError.InvalidState, "Sender chain is too long.");
        return new SenderChain
        {
            Iteration = chain.Iteration + 1,
            Seed = ByteString.CopyFrom(HMACSHA256.HashData(chain.Seed.Span, [2])),
        };
    }

    internal static (byte[] CipherKey, byte[] Iv) Derive(SenderMessage message)
    {
        Span<byte> expanded = stackalloc byte[48];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, message.Seed.Span, expanded, default, "WhisperGroup"u8);
        var result = (expanded[16..].ToArray(), expanded[..16].ToArray());
        CryptographicOperations.ZeroMemory(expanded);
        return result;
    }

    internal static SenderMessage Consume(SenderKeyStateStructure state, SenderChain chain, uint iteration)
    {
        var skipped = state.SenderMessageKeys;
        if (chain.Iteration > iteration)
        {
            for (int i = 0; i < skipped.Count; i++)
            {
                if (skipped[i].Iteration != iteration)
                    continue;
                var key = skipped[i];
                skipped.RemoveAt(i);
                return key;
            }
            throw new SignalProtocolException(SignalProtocolError.DuplicatedMessage,
                $"Sender key iteration {iteration} was already consumed at iteration {chain.Iteration}.");
        }

        if (iteration - chain.Iteration > ProtocolLimits.MaxForwardJumps)
            throw Session.InvalidMessage("Group message is too far into the future.");
        while (chain.Iteration < iteration)
        {
            skipped.Add(MessageKey(chain));
            while (skipped.Count > ProtocolLimits.MaxMessageKeys)
                skipped.RemoveAt(0);
            chain = Advance(chain);
        }
        state.SenderChainKey = Advance(chain);
        return MessageKey(chain);
    }
}
