// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/test/x25519_scka/states.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace LibSignal.Spqr.Tests;

// The Rust x25519_scka test helper uses Ristretto255 points and scalars.
internal sealed class RistrettoScka(Direction direction) : IScka<byte[]>
{
    private enum Phase { InitialSend, InitialRecv, Send, Recv }

    private const byte KeyType = 1;
    private static readonly byte[] Identity = new byte[32];
    private Phase phase = direction == Direction.A2B ? Phase.InitialSend : Phase.InitialRecv;
    private ulong epoch;
    private byte[]? localPublic;
    private byte[]? remotePublic;
    private byte[]? privateScalar;

    static RistrettoScka()
    {
        if (SodiumInit() < 0)
            throw new InvalidOperationException("Could not initialize the Ristretto test backend.");
    }

    /// <inheritdoc/>
    public ulong? VulnerableEpoch => epoch;

    /// <inheritdoc/>
    public (SckaOutput Output, SckaMessage<byte[]> Message) Send(ISpqrRandom rng)
    {
        if (phase == Phase.InitialRecv)
            return (new SckaOutput(0, null), new SckaMessage<byte[]>(epoch, Encode(Identity)));
        if (phase == Phase.Recv)
            return (new SckaOutput(epoch - 1, null), new SckaMessage<byte[]>(epoch - 1, Encode(localPublic!)));

        var wide = new byte[64];
        rng.Fill(wide);
        var scalar = Reduce(wide);
        localPublic = new byte[32];
        if (!IsZero(scalar) && ScalarMultiplyBase(localPublic, scalar) != 0)
            throw new InvalidOperationException("Invalid Ristretto scalar.");

        EpochSecret? key = null;
        if (phase == Phase.Send)
        {
            var shared = Multiply(scalar, remotePublic!);
            privateScalar = new byte[32];
            ScalarMultiply(privateScalar, scalar, Reduce(SHA512.HashData(shared)));
            key = new EpochSecret(epoch, shared);
            remotePublic = null;
        }
        else
        {
            privateScalar = scalar;
        }

        ulong messageEpoch = epoch++;
        phase = Phase.Recv;
        return (new SckaOutput(messageEpoch, key), new SckaMessage<byte[]>(messageEpoch, Encode(localPublic)));
    }

    /// <inheritdoc/>
    public SckaOutput Recv(SckaMessage<byte[]> message)
    {
        if (phase == Phase.InitialSend)
            return new SckaOutput(0, null);
        if (phase == Phase.Send)
            return new SckaOutput(epoch - 1, null);
        if (message.Payload.Length != 33 || message.Payload[0] != KeyType)
            throw new SpqrException(Error.MsgDecode);
        if (message.Epoch < epoch)
            return new SckaOutput(epoch, null);
        if (message.Epoch > epoch)
            throw new SpqrException(Error.EpochOutOfRange, message.Epoch);

        remotePublic = message.Payload[1..];
        if (IsValidPoint(remotePublic) != 1)
            throw new SpqrException(Error.MsgDecode);

        EpochSecret? key = null;
        if (phase == Phase.Recv)
        {
            var shared = Multiply(privateScalar!, remotePublic);
            remotePublic = Multiply(Reduce(SHA512.HashData(shared)), remotePublic);
            key = new EpochSecret(epoch, shared);
            privateScalar = null;
            localPublic = null;
        }

        phase = Phase.Send;
        return new SckaOutput(epoch++, key);
    }

    private static byte[] Encode(byte[] point)
    {
        var output = new byte[33];
        output[0] = KeyType;
        point.CopyTo(output, 1);
        return output;
    }

    private static bool IsZero(byte[] point) => CryptographicOperations.FixedTimeEquals(point, Identity);

    private static byte[] Reduce(byte[] scalar)
    {
        var output = new byte[32];
        ScalarReduce(output, scalar);
        return output;
    }

    private static byte[] Multiply(byte[] scalar, byte[] point)
    {
        var output = new byte[32];
        if (!IsZero(scalar) && !IsZero(point) && PointMultiply(output, scalar, point) != 0)
            throw new SpqrException(Error.ErroneousDataReceived);
        return output;
    }

    [DllImport("libsodium", EntryPoint = "sodium_init", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumInit();

    [DllImport("libsodium", EntryPoint = "crypto_core_ristretto255_is_valid_point", CallingConvention = CallingConvention.Cdecl)]
    private static extern int IsValidPoint(byte[] point);

    [DllImport("libsodium", EntryPoint = "crypto_scalarmult_ristretto255_base", CallingConvention = CallingConvention.Cdecl)]
    private static extern int ScalarMultiplyBase([Out] byte[] result, byte[] scalar);

    [DllImport("libsodium", EntryPoint = "crypto_scalarmult_ristretto255", CallingConvention = CallingConvention.Cdecl)]
    private static extern int PointMultiply([Out] byte[] result, byte[] scalar, byte[] point);

    [DllImport("libsodium", EntryPoint = "crypto_core_ristretto255_scalar_reduce", CallingConvention = CallingConvention.Cdecl)]
    private static extern void ScalarReduce([Out] byte[] result, byte[] wide);

    [DllImport("libsodium", EntryPoint = "crypto_core_ristretto255_scalar_mul", CallingConvention = CallingConvention.Cdecl)]
    private static extern void ScalarMultiply([Out] byte[] result, byte[] left, byte[] right);
}
