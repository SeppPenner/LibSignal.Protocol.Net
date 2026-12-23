// Copyright 2014-2016 Open Whisper Systems.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushTransportDetails.java (Signal-Android v8.40.2).

#nullable enable

using System;

namespace LibSignal.Service.Crypto;

/// <summary>Pads Signal messages before encryption and strips padding after decryption.</summary>
public static class PushTransportDetails
{
    private const int PaddingBlockSize = 80;

    /// <summary>Appends a terminator and zero padding, reserving one byte for cipher padding.</summary>
    public static byte[] GetPaddedMessageBody(ReadOnlySpan<byte> message)
    {
        int blocks = checked((message.Length + PaddingBlockSize + 1) / PaddingBlockSize);
        var padded = new byte[checked(blocks * PaddingBlockSize - 1)];
        message.CopyTo(padded);
        padded[message.Length] = 0x80;
        return padded;
    }

    /// <summary>Strips trailing padding. If the last nonzero byte is malformed, returns the full message.</summary>
    public static byte[] GetStrippedPaddingMessageBody(ReadOnlySpan<byte> padded)
    {
        var beforeZeros = padded.TrimEnd((byte)0);
        if (beforeZeros.IsEmpty)
            return [];
        return beforeZeros[^1] == 0x80 ? beforeZeros[..^1].ToArray() : padded.ToArray();
    }
}
