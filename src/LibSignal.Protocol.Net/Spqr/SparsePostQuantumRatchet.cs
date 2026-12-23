// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/lib.rs (spqr v1.7.1).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Spqr.Proto;
using LibSignal.Spqr.V1.Chunked;
using Negotiation = LibSignal.Spqr.Proto.PqRatchetState.Types.VersionNegotiation;

namespace LibSignal.Spqr;

/// <summary>Operates a Sparse Post Quantum Ratchet using serialized state and messages.</summary>
/// <remarks>Persist the returned state only after the enclosing protocol accepts the operation.</remarks>
public static class SparsePostQuantumRatchet
{
    /// <summary>The version that disables SPQR.</summary>
    public const Version DisabledVersion = Version.V0;
    /// <summary>The highest implemented protocol version.</summary>
    public const Version MaxVersion = Version.V1;

    /// <summary>Returns the serialized state for a disabled ratchet.</summary>
    public static byte[] EmptyState() => [];

    /// <summary>Creates the serialized initial state for a new ratchet.</summary>
    public static byte[] InitialState(Params parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (parameters.Version == Version.V0)
            return EmptyState();
        if (parameters.Version != Version.V1 || parameters.MinVersion > MaxVersion)
            throw new SpqrException(Error.InvalidParams, detail: "Unknown SPQR version.");

        return new PqRatchetState
        {
            VersionNegotiation = new Negotiation
            {
                AuthKey = ByteString.CopyFrom(parameters.AuthKey),
                Direction = (Proto.Direction)parameters.Direction,
                MinVersion = (Proto.Version)parameters.MinVersion,
                ChainParams = Chain.EncodeParams(parameters.ChainParams)
            },
            V1 = ChunkedState.Initial(parameters.Direction, parameters.AuthKey).ToProto()
        }.ToByteArray();
    }

    /// <summary>Reads the protocol version and negotiation status from stored state.</summary>
    public static CurrentVersion CurrentVersion(byte[] state)
    {
        var proto = Serialization.DecodeState(state);
        return new CurrentVersion(StateVersion(proto), proto.VersionNegotiation is { } negotiation
            ? Serialization.DecodeVersion(negotiation.MinVersion)
            : null);
    }

    /// <summary>Produces the next ratchet message with the system cryptographic RNG.</summary>
    public static SendResult Send(byte[] state) => Send(state, SystemSpqrRandom.Instance);

    /// <summary>Produces the next ratchet message using the supplied source of randomness.</summary>
    /// <param name="state">The current serialized state.</param>
    /// <param name="rng">A cryptographically secure source of fresh randomness.</param>
    public static SendResult Send(byte[] state, ISpqrRandom rng)
    {
        ArgumentNullException.ThrowIfNull(rng);
        var proto = Serialization.DecodeState(state);
        if (proto.V1 is null)
            return new SendResult(EmptyState(), [], null);

        var (next, message, epochKey) = ChunkedState.FromProto(proto.V1).Send(rng);
        var negotiation = proto.VersionNegotiation;
        Chain? chain = null;
        if (proto.Chain is not null)
            chain = Chain.FromProto(proto.Chain);
        else if (negotiation is null)
            throw new SpqrException(Error.ChainNotAvailable);
        else if (negotiation.MinVersion > Proto.Version.V0)
            chain = ReadChain(null, negotiation);

        uint index = 0;
        byte[]? key = null;
        if (chain is null)
        {
            if (epochKey is not null)
                throw new SpqrException(Error.ChainNotAvailable);
        }
        else
        {
            if (epochKey is not null)
                chain.AddEpoch(epochKey);
            if (message.Epoch == 0)
                throw new SpqrException(Error.StateDecode);
            (index, key) = chain.SendKey(message.Epoch - 1);
        }

        var newState = new PqRatchetState
        {
            V1 = next.ToProto(), VersionNegotiation = negotiation, Chain = chain?.ToProto()
        };
        return new SendResult(newState.ToByteArray(), message.Serialize(index), MessageKey(key));
    }

    /// <summary>Processes a peer's ratchet message and returns the resulting serialized state and key.</summary>
    public static RecvResult Recv(byte[] state, byte[] message)
    {
        var (version, epoch, index, offset) = Serialization.ReadPreamble(message);
        var proto = Serialization.DecodeState(state);
        byte current = (byte)StateVersion(proto);
        var negotiation = proto.VersionNegotiation;
        byte minimum = negotiation is null ? current : unchecked((byte)negotiation.MinVersion);
        if (version < minimum)
            throw new SpqrException(Error.MinimumVersion);
        if (version != current && negotiation is null && current != 0)
            throw new SpqrException(Error.VersionMismatch);
        if (current == 0)
            return new RecvResult(EmptyState(), null);

        if (version > current)
        {
            var higherVersionChain = ReadChain(proto.Chain, negotiation);
            var higherVersionKey = higherVersionChain.RecvKey(0, index);
            Serialization.Required(negotiation).MinVersion = (Proto.Version)current;
            proto.Chain = higherVersionChain.ToProto();
            return new RecvResult(proto.ToByteArray(), MessageKey(higherVersionKey));
        }

        if (version < current)
        {
            var pending = Serialization.Required(negotiation);
            _ = Serialization.DecodeDirection(pending.Direction);
            _ = ReadChain(proto.Chain, pending);
            return new RecvResult(EmptyState(), null);
        }

        var payload = RatchetMessage.Deserialize(epoch, message.AsSpan(offset));
        var (next, epochKey) = ChunkedState.FromProto(Serialization.Required(proto.V1)).Recv(payload);
        var chain = ReadChain(proto.Chain, negotiation);
        if (epochKey is not null)
            chain.AddEpoch(epochKey);

        byte[] key;
        try
        {
            key = chain.RecvKey(epoch - 1, index);
        }
        catch (SpqrException exception) when (exception.Kind == Error.EpochOutOfRange)
        {
            throw new SpqrException(Error.EpochOutOfRange, epoch);
        }

        return new RecvResult(new PqRatchetState { V1 = next.ToProto(), Chain = chain.ToProto() }.ToByteArray(),
            MessageKey(key));
    }

    private static Version StateVersion(PqRatchetState state) => state.V1 is null ? Version.V0 : Version.V1;

    private static byte[]? MessageKey(byte[]? key) => key is { Length: > 0 } ? key : null;

    private static Chain ReadChain(Proto.Chain? chain, Negotiation? negotiation)
    {
        if (chain is not null)
            return Chain.FromProto(chain);
        if (negotiation is null)
            throw new SpqrException(Error.ChainNotAvailable);
        var direction = Serialization.DecodeDirection(negotiation.Direction);
        return Chain.Create(negotiation.AuthKey.Span, direction,
            negotiation.ChainParams ?? throw new SpqrException(Error.ChainNotAvailable));
    }
}
