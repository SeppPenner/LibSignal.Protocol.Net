// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/triple_ratchet.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Protocol.Proto.Storage;
using Spqr = LibSignal.Spqr;

namespace LibSignal.Protocol;

internal static class TripleRatchet
{
    internal static SignalMessage Encrypt(SessionStructure state, ReadOnlySpan<byte> plaintext,
        (ProtocolAddress Sender, ProtocolAddress Recipient)? addresses, RandomNumberGenerator? random)
    {
        var sender = SessionState.SenderChain(state);
        var ratchetKey = DoubleRatchet.ReadSenderKey(sender);
        var chainKey = ChainKey.FromStorage(sender);
        if (SessionState.Version(state) > byte.MaxValue)
            throw SessionState.Invalid("Session version does not fit in a byte.");
        var local = SessionState.LocalIdentity(state);
        var remote = SessionState.RemoteIdentity(state) ?? throw SessionState.Invalid("Missing remote identity.");

        Spqr.SendResult sent;
        try
        {
            byte[] pqState = state.PqRatchetState.ToByteArray();
            sent = random is null ? Spqr.SparsePostQuantumRatchet.Send(pqState) :
                Spqr.SparsePostQuantumRatchet.Send(pqState, new SpqrRandom(random));
        }
        catch (Spqr.SpqrException exception)
        {
            throw new SignalProtocolException(SignalProtocolError.InvalidState, "Post-quantum ratchet send failed.", exception);
        }

        var keys = MessageKeys.Generate(chainKey.CreateMessageKey(), sent.Key);
        byte[] ciphertext = Aes256Cbc.Encrypt(plaintext, keys.CipherKey, keys.Iv);
        var message = SignalMessage.Create((byte)SessionState.Version(state), keys.MacKey, addresses,
            ratchetKey.PublicKey, chainKey.Index, state.PreviousCounter, ciphertext, local, remote, sent.Message);
        sender.ChainKey = chainKey.Advance().ToStorage();
        state.PqRatchetState = ByteString.CopyFrom(sent.State);
        return message;
    }

    // The caller supplies a tentative state and publishes it only after authentication succeeds.
    internal static byte[] Decrypt(SessionStructure state, ProtocolAddress remoteAddress, ProtocolAddress localAddress,
        SignalMessage ciphertext, RandomNumberGenerator? random)
    {
        if (SessionState.Version(state) != ciphertext.MessageVersion)
            throw new SignalProtocolException(SignalProtocolError.UnrecognizedMessageVersion,
                $"Unrecognized message version {ciphertext.MessageVersion}.");
        var local = SessionState.LocalIdentity(state);
        var remote = SessionState.RemoteIdentity(state) ?? throw SessionState.Invalid("Missing remote identity.");
        bool selfSession = local.IsSameAccount(localAddress, remote, remoteAddress);
        var messageKey = DoubleRatchet.Consume(state, ciphertext.SenderRatchetKey, ciphertext.Counter, selfSession, random);

        Spqr.RecvResult received;
        try
        {
            received = Spqr.SparsePostQuantumRatchet.Recv(state.PqRatchetState.ToByteArray(), ciphertext.PqRatchet.ToArray());
        }
        catch (Spqr.SpqrException exception)
        {
            throw new SignalProtocolException(exception.Kind == Spqr.Error.StateDecode ? SignalProtocolError.InvalidState :
                SignalProtocolError.InvalidMessage, "Post-quantum ratchet receive failed.", exception);
        }

        var keys = MessageKeys.Generate(messageKey, received.Key);
        if (!ciphertext.VerifyMacWithAddresses(remoteAddress, localAddress, remote, local, keys.MacKey))
            throw new SignalProtocolException(SignalProtocolError.InvalidMessage, "MAC verification failed.");

        try
        {
            byte[] plaintext = Aes256Cbc.Decrypt(ciphertext.Body.Span, keys.CipherKey, keys.Iv);
            state.PqRatchetState = ByteString.CopyFrom(received.State);
            return plaintext;
        }
        catch (CryptographicException exception)
        {
            throw new SignalProtocolException(SignalProtocolError.InvalidMessage, "Failed to decrypt ciphertext.", exception);
        }
    }

    private sealed class SpqrRandom(RandomNumberGenerator random) : Spqr.ISpqrRandom
    {
        /// <inheritdoc/>
        public void Fill(Span<byte> destination) => random.GetBytes(destination);
    }
}
