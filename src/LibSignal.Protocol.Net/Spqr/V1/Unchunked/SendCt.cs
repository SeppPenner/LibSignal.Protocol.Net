// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/v1/unchunked/send_ct.rs, src/v1/unchunked/send_ct/serialize.rs and src/incremental_mlkem768.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using Kem = LibSignal.Crypto.MlKem.MlKem768Incremental;
using State = LibSignal.Spqr.Proto.V1State.Types.Unchunked.Types;

namespace LibSignal.Spqr.V1.Unchunked;

internal static class SendCt
{
    internal static State.NoHeaderReceived Initial(ReadOnlySpan<byte> key) =>
        new() { Epoch = 1, Auth = Authenticator.Create(key, 1).ToProto() };

    internal static State.HeaderReceived RecvHeader(State.NoHeaderReceived state, ReadOnlySpan<byte> header,
        ReadOnlySpan<byte> mac)
    {
        Authenticator.FromProto(state.Auth).VerifyHeader(state.Epoch, header, mac);
        return new State.HeaderReceived { Epoch = state.Epoch, Auth = state.Auth, Hdr = ByteString.CopyFrom(header) };
    }

    internal static (State.Ct1Sent State, byte[] Ct1, EpochSecret Key) SendCt1(State.HeaderReceived state,
        ISpqrRandom rng)
    {
        Span<byte> randomness = stackalloc byte[32];
        rng.Fill(randomness);
        var (ct1, encapsulationState, shared) = Kem.Encapsulate1(state.Hdr.Span, randomness);
        CryptographicOperations.ZeroMemory(randomness);
        var secret = Kdf.DeriveSckaSecret(shared, state.Epoch);
        CryptographicOperations.ZeroMemory(shared);
        var auth = Authenticator.FromProto(state.Auth).Update(state.Epoch, secret);
        return (new State.Ct1Sent
        {
            Epoch = state.Epoch, Auth = auth.ToProto(), Hdr = state.Hdr,
            Es = ByteString.CopyFrom(encapsulationState), Ct1 = ByteString.CopyFrom(ct1)
        }, ct1, new EpochSecret(state.Epoch, secret));
    }

    internal static State.Ct1SentEkReceived RecvEk(State.Ct1Sent state, byte[] ek)
    {
        if (!Kem.ValidatePkBytes(state.Hdr.Span, ek))
            throw new SpqrException(Error.ErroneousDataReceived);

        return new State.Ct1SentEkReceived
        {
            Epoch = state.Epoch, Auth = state.Auth, Ct1 = state.Ct1, Es = state.Es, Ek = ByteString.CopyFrom(ek)
        };
    }

    internal static (State.Ct2Sent State, byte[] Ct2, byte[] Mac) SendCt2(State.Ct1SentEkReceived state)
    {
        // Old libcrux versions could serialize the coefficient arrays in the wrong byte order.
        var repaired = Kem.RepairLegacyEncapsulationState(state.Es.Span);
        try
        {
            var ct2 = Kem.Encapsulate2(repaired is null ? state.Es.Span : repaired, state.Ek.Span);
            var mac = Authenticator.FromProto(state.Auth).MacCiphertext(state.Epoch, Join(state.Ct1.Span, ct2));
            return (new State.Ct2Sent { Epoch = state.Epoch, Auth = state.Auth }, ct2, mac);
        }
        finally
        {
            if (repaired is not null)
                CryptographicOperations.ZeroMemory(repaired);
        }
    }

    internal static State.KeysUnsampled RecvNextEpoch(State.Ct2Sent state, ulong nextEpoch) =>
        new() { Epoch = nextEpoch, Auth = state.Auth };

    internal static byte[] Join(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        var combined = new byte[first.Length + second.Length];
        first.CopyTo(combined);
        second.CopyTo(combined.AsSpan(first.Length));
        return combined;
    }

    internal static State.NoHeaderReceived Decode(State.NoHeaderReceived? state)
    {
        if (state?.Auth is null)
            throw new SpqrException(Error.StateDecode);
        return state;
    }

    internal static State.HeaderReceived Decode(State.HeaderReceived? state)
    {
        if (state?.Auth is null || state.Hdr.Length != Kem.HeaderSize)
            throw new SpqrException(Error.StateDecode);
        return state;
    }

    internal static State.Ct1Sent Decode(State.Ct1Sent? state)
    {
        if (state?.Auth is null || state.Hdr.Length != Kem.HeaderSize || state.Ct1.Length != Kem.Ciphertext1Size
            || !Kem.EncapsulationStateIsUsable(state.Es.Span))
            throw new SpqrException(Error.StateDecode);
        return state;
    }

    internal static State.Ct1SentEkReceived Decode(State.Ct1SentEkReceived? state)
    {
        if (state?.Auth is null || state.Ct1.Length != Kem.Ciphertext1Size
            || !Kem.EncapsulationStateIsUsable(state.Es.Span) || !Kem.EkCanonical(state.Ek.Span))
            throw new SpqrException(Error.StateDecode);
        return state;
    }

    internal static State.Ct2Sent Decode(State.Ct2Sent? state)
    {
        if (state?.Auth is null)
            throw new SpqrException(Error.StateDecode);
        return state;
    }
}
