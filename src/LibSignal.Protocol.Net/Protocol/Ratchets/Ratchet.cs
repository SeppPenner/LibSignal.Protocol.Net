// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/ratchet.rs (libsignal v0.110.0).

#nullable enable

using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;
using Spqr = LibSignal.Spqr;
using Chain = LibSignal.Protocol.Proto.Storage.SessionStructure.Types.Chain;

namespace LibSignal.Protocol;

/// <summary>Initializes ratchet state from the two sides of a PQXDH handshake.</summary>
public static class Ratchet
{
    /// <summary>Creates a session record for the initiator.</summary>
    public static SessionRecord InitializeInitiator(InitiatorParameters parameters, RandomNumberGenerator? random = null) =>
        new() { Active = CreateInitiator(parameters, random) };

    /// <summary>Creates a session record for the recipient.</summary>
    public static SessionRecord InitializeRecipient(RecipientParameters parameters, KeyPair initialRatchetKey) =>
        new() { Active = CreateRecipient(parameters, initialRatchetKey) };

    internal static SessionStructure CreateInitiator(InitiatorParameters parameters, RandomNumberGenerator? random)
    {
        var (ciphertext, keys) = Pqxdh.Initiate(parameters, random);
        var senderKey = KeyPair.Generate(random);
        var (root, senderChain) = RootKey.CreateChain(keys.Root, parameters.TheirRatchetKey, senderKey.PrivateKey);
        var state = CreateState(parameters.OurIdentity.IdentityKey, parameters.TheirIdentity,
            parameters.OurEphemeralKey.PublicKey, root, keys.PqKey, Spqr.Direction.A2B, parameters.SelfSession);
        state.SenderChain = CreateChain(senderKey.PublicKey, senderKey.PrivateKey, senderChain);
        state.ReceiverChains.Add(CreateChain(parameters.TheirRatchetKey, null, keys.Chain));
        state.PendingKyberPreKey = new SessionStructure.Types.PendingKyberPreKey
        {
            PreKeyId = uint.MaxValue,
            Ciphertext = ByteString.CopyFrom(ciphertext),
        };
        return state;
    }

    internal static SessionStructure CreateRecipient(RecipientParameters parameters, KeyPair initialRatchetKey)
    {
        var keys = Pqxdh.Accept(parameters);
        var state = CreateState(parameters.OurIdentity.IdentityKey, parameters.TheirIdentity, parameters.TheirEphemeralKey,
            keys.Root, keys.PqKey, Spqr.Direction.B2A, parameters.SelfSession);
        state.SenderChain = CreateChain(initialRatchetKey.PublicKey, initialRatchetKey.PrivateKey, keys.Chain);
        return state;
    }

    internal static Chain CreateChain(PublicKey publicKey, PrivateKey? privateKey, ChainKey key) => new()
    {
        SenderRatchetKey = ByteString.CopyFrom(publicKey.Serialize()),
        SenderRatchetKeyPrivate = privateKey is null ? ByteString.Empty : ByteString.CopyFrom(privateKey.Serialize()),
        ChainKey = key.ToStorage(),
    };

    private static SessionStructure CreateState(IdentityKey local, IdentityKey remote, PublicKey baseKey,
        byte[] root, byte[] pqKey, Spqr.Direction direction, bool selfSession)
    {
        byte[] pqState;
        try
        {
            pqState = Spqr.SparsePostQuantumRatchet.InitialState(new Spqr.Params(direction, Spqr.Version.V1,
                Spqr.Version.V1, pqKey, new Spqr.ChainParams(selfSession ? uint.MaxValue : ProtocolLimits.MaxForwardJumps,
                    ProtocolLimits.MaxMessageKeys)));
        }
        catch (Spqr.SpqrException exception)
        {
            throw new SignalProtocolException(SignalProtocolError.InvalidArgument,
                $"Could not create initial {direction} post-quantum ratchet state.", exception);
        }
        return new SessionStructure
        {
            SessionVersion = MessageEncoding.CurrentVersion,
            LocalIdentityPublic = ByteString.CopyFrom(local.Serialize()),
            RemoteIdentityPublic = ByteString.CopyFrom(remote.Serialize()),
            RootKey = ByteString.CopyFrom(root),
            AliceBaseKey = ByteString.CopyFrom(baseKey.Serialize()),
            PqRatchetState = ByteString.CopyFrom(pqState),
        };
    }
}
