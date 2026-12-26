// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/double_ratchet.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;
using Chain = LibSignal.Protocol.Proto.Storage.SessionStructure.Types.Chain;

namespace LibSignal.Protocol;

internal static class DoubleRatchet
{
    internal static Chain.Types.MessageKey Consume(SessionStructure state, PublicKey remoteRatchetKey, uint counter,
        bool selfSession, RandomNumberGenerator? random)
    {
        if (state.RootKey.Length != 32)
            throw SessionState.Invalid("Invalid root key.");

        KeyPair? sender = null;
        ChainKey? senderChainKey = null;
        if (state.SenderChain is { } senderChain)
        {
            sender = ReadSenderKey(senderChain);
            senderChainKey = ChainKey.FromStorage(senderChain);
        }

        Chain? chain = FindReceiverChain(state, remoteRatchetKey);
        if (chain is null)
            chain = CreateReceiverChain(state, sender, senderChainKey, remoteRatchetKey, random);
        else if (sender is not null && senderChainKey is not null)
            state.SenderChain = Ratchet.CreateChain(sender.PublicKey, sender.PrivateKey, senderChainKey);
        ChainKey key = ChainKey.FromStorage(chain);

        if (key.Index > counter)
        {
            for (int i = 0; i < chain.MessageKeys.Count; i++)
            {
                if (chain.MessageKeys[i].Index != counter)
                    continue;
                var skipped = chain.MessageKeys[i];
                chain.MessageKeys.RemoveAt(i);
                return skipped;
            }
            throw new SignalProtocolException(SignalProtocolError.DuplicatedMessage,
                $"Message counter {counter} was already consumed at chain index {key.Index}.");
        }

        if (!selfSession && counter - key.Index > ProtocolLimits.MaxForwardJumps)
            throw new SignalProtocolException(SignalProtocolError.InvalidMessage, "Message is too far into the future.");

        while (key.Index < counter)
        {
            chain.MessageKeys.Insert(0, key.CreateMessageKey());
            if (chain.MessageKeys.Count > ProtocolLimits.MaxMessageKeys)
                chain.MessageKeys.RemoveAt(chain.MessageKeys.Count - 1);
            key = key.Advance();
        }
        chain.ChainKey = key.Advance().ToStorage();
        return key.CreateMessageKey();
    }

    internal static KeyPair ReadSenderKey(Chain chain)
    {
        try
        {
            return KeyPair.FromPublicAndPrivate(chain.SenderRatchetKey.Span, chain.SenderRatchetKeyPrivate.Span);
        }
        catch (CurveException exception)
        {
            throw SessionState.Invalid("Invalid sender ratchet key pair.", exception);
        }
    }

    private static Chain? FindReceiverChain(SessionStructure state, PublicKey theirRatchetKey)
    {
        foreach (var chain in state.ReceiverChains)
        {
            try
            {
                if (PublicKey.Deserialize(chain.SenderRatchetKey.Span).Equals(theirRatchetKey))
                    return chain;
            }
            catch (CurveException)
            {
                // A corrupt, unrelated receiver chain does not prevent a decrypt.
            }
        }
        return null;
    }

    private static Chain CreateReceiverChain(SessionStructure state, KeyPair? sender, ChainKey? senderChainKey,
        PublicKey theirRatchetKey, RandomNumberGenerator? random)
    {
        if (sender is null || senderChainKey is null)
            throw SessionState.Invalid("Missing sender chain.");
        var (receiveRoot, receiverKey) = RootKey.CreateChain(state.RootKey.Span, theirRatchetKey, sender.PrivateKey);
        var nextSender = KeyPair.Generate(random);
        var (senderRoot, nextSenderKey) = RootKey.CreateChain(receiveRoot, theirRatchetKey, nextSender.PrivateKey);
        state.PreviousCounter = senderChainKey.Index == 0 ? 0 : senderChainKey.Index - 1;
        state.RootKey = ByteString.CopyFrom(senderRoot);
        state.SenderChain = Ratchet.CreateChain(nextSender.PublicKey, nextSender.PrivateKey, nextSenderKey);

        var receiver = Ratchet.CreateChain(theirRatchetKey, null, receiverKey);
        state.ReceiverChains.Add(receiver);
        while (state.ReceiverChains.Count > ProtocolLimits.MaxReceiverChains)
            state.ReceiverChains.RemoveAt(0);
        return receiver;
    }
}
