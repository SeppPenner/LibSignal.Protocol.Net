// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/v1/unchunked/send_ek.rs and src/v1/unchunked/send_ek/serialize.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using Kem = LibSignal.Crypto.MlKem.MlKem768Incremental;
using State = LibSignal.Spqr.Proto.V1State.Types.Unchunked.Types;

namespace LibSignal.Spqr.V1.Unchunked;

internal static class SendEk
{
    internal static State.KeysUnsampled Initial(ReadOnlySpan<byte> key) =>
        new() { Epoch = 1, Auth = Authenticator.Create(key, 1).ToProto() };

    internal static (State.HeaderSent State, byte[] Header, byte[] Mac) SendHeader(
        State.KeysUnsampled state, ISpqrRandom rng)
    {
        Span<byte> seed = stackalloc byte[64];
        rng.Fill(seed);
        using var keys = Kem.KeyPairCompressedBytes.FromSeed(seed);
        CryptographicOperations.ZeroMemory(seed);
        var header = keys.Pk1.ToArray();
        var mac = Authenticator.FromProto(state.Auth).MacHeader(state.Epoch, header);
        return (new State.HeaderSent
        {
            Epoch = state.Epoch, Auth = state.Auth, Ek = ByteString.CopyFrom(keys.Pk2), Dk = ByteString.CopyFrom(keys.Sk)
        }, header, mac);
    }

    internal static (State.EkSent State, ByteString Ek) SendKey(State.HeaderSent state) =>
        (new State.EkSent { Epoch = state.Epoch, Auth = state.Auth, Dk = state.Dk }, state.Ek);

    internal static State.EkSentCt1Received RecvCt1(State.EkSent state, byte[] ciphertext) =>
        new() { Epoch = state.Epoch, Auth = state.Auth, Dk = state.Dk, Ct1 = ByteString.CopyFrom(ciphertext) };

    internal static (State.NoHeaderReceived State, EpochSecret Key) RecvCt2(State.EkSentCt1Received state,
        ReadOnlySpan<byte> ct2, ReadOnlySpan<byte> mac)
    {
        var shared = Kem.DecapsulateCompressedKey(state.Dk.Span, state.Ct1.Span, ct2);
        var secret = Kdf.DeriveSckaSecret(shared, state.Epoch);
        CryptographicOperations.ZeroMemory(shared);
        var auth = Authenticator.FromProto(state.Auth).Update(state.Epoch, secret);
        auth.VerifyCiphertext(state.Epoch, SendCt.Join(state.Ct1.Span, ct2), mac);
        if (state.Epoch == ulong.MaxValue)
            throw new SpqrException(Error.EpochOverflow);
        return (new State.NoHeaderReceived { Epoch = state.Epoch + 1, Auth = auth.ToProto() },
            new EpochSecret(state.Epoch, secret));
    }

    internal static State.KeysUnsampled Decode(State.KeysUnsampled? state)
    {
        if (state?.Auth is null)
            throw new SpqrException(Error.StateDecode);
        return state;
    }

    internal static State.HeaderSent Decode(State.HeaderSent? state)
    {
        if (state?.Auth is null || state.Dk.Length != Kem.CompressedKeyPairSize || state.Ek.Length != Kem.EncapsulationKeySize)
            throw new SpqrException(Error.StateDecode);
        return state;
    }

    internal static State.EkSent Decode(State.EkSent? state)
    {
        if (state?.Auth is null || state.Dk.Length != Kem.CompressedKeyPairSize)
            throw new SpqrException(Error.StateDecode);
        return state;
    }

    internal static State.EkSentCt1Received Decode(State.EkSentCt1Received? state)
    {
        if (state?.Auth is null || state.Dk.Length != Kem.CompressedKeyPairSize || state.Ct1.Length != Kem.Ciphertext1Size)
            throw new SpqrException(Error.StateDecode);
        return state;
    }
}
