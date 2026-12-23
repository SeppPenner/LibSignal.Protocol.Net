// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/authenticator.rs, src/authenticator/serialize.rs and src/util.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using AuthenticatorProto = LibSignal.Spqr.Proto.Authenticator;

namespace LibSignal.Spqr;

internal sealed class Authenticator(byte[] rootKey, byte[] macKey)
{
    internal const int MacSize = 32;

    internal static Authenticator Create(ReadOnlySpan<byte> key, ulong epoch) =>
        new Authenticator(new byte[32], new byte[32]).Update(epoch, key);

    internal Authenticator Update(ulong epoch, ReadOnlySpan<byte> key)
    {
        var input = new byte[rootKey.Length + key.Length];
        rootKey.CopyTo(input, 0);
        key.CopyTo(input.AsSpan(rootKey.Length));
        var result = Kdf.Derive(ReadOnlySpan<byte>.Empty, input,
            Kdf.WithEpoch("Signal_PQCKA_V1_MLKEM768:Authenticator Update"u8, epoch), 64);
        return new Authenticator(result[..32], result[32..]);
    }

    internal byte[] MacHeader(ulong epoch, ReadOnlySpan<byte> header) =>
        HMACSHA256.HashData(macKey, Kdf.WithEpoch("Signal_PQCKA_V1_MLKEM768:ekheader"u8, epoch, header));

    internal byte[] MacCiphertext(ulong epoch, ReadOnlySpan<byte> ciphertext) =>
        HMACSHA256.HashData(macKey, Kdf.WithEpoch("Signal_PQCKA_V1_MLKEM768:ciphertext"u8, epoch, ciphertext));

    internal void VerifyHeader(ulong epoch, ReadOnlySpan<byte> header, ReadOnlySpan<byte> expected) =>
        Verify(expected, MacHeader(epoch, header), AuthenticatorError.InvalidHdrMac);

    internal void VerifyCiphertext(ulong epoch, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> expected) =>
        Verify(expected, MacCiphertext(epoch, ciphertext), AuthenticatorError.InvalidCtMac);

    private static void Verify(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, AuthenticatorError cause)
    {
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            throw new SpqrException(Error.MacVerifyFailed, detail: cause.ToString());
    }

    internal AuthenticatorProto ToProto() =>
        new() { RootKey = ByteString.CopyFrom(rootKey), MacKey = ByteString.CopyFrom(macKey) };

    internal static Authenticator FromProto(AuthenticatorProto proto) =>
        new(proto.RootKey.ToByteArray(), proto.MacKey.ToByteArray());
}
