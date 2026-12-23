// Copyright 2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/AttachmentCipherStreamUtil.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;

namespace LibSignal.Service.Crypto;

/// <summary>Computes sizes and digests for the attachment cipher format.</summary>
public static class AttachmentCipherStreamUtil
{
    /// <summary>Returns the transmitted byte length for the given plaintext length, including any external padding.</summary>
    public static long GetCiphertextLength(long plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        return checked(48 + (plaintextLength / 16 + 1) * 16);
    }

    /// <summary>Returns the minimum plaintext length for the given ciphertext length.</summary>
    public static long GetPlaintextLength(long ciphertextLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(ciphertextLength, 64L);
        return ((ciphertextLength - 48) / 16 - 1) * 16;
    }

    /// <summary>Returns the maximum unpadded input length that fits after padding and encryption.</summary>
    public static long GetMaxPlaintextSizeForCiphertext(long ciphertextMax) =>
        PaddingInputStream.GetMaxUnpaddedSize(GetPlaintextLength(ciphertextMax));

    /// <summary>Computes the transmitted digest without storing the encrypted attachment.</summary>
    public static byte[] ComputeCiphertextSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv, Stream plaintext)
    {
        var encrypting = new AttachmentCipherOutputStream(Stream.Null, key, iv);
        using (encrypting)
            plaintext.CopyTo(encrypting);
        return encrypting.TransmittedDigest!.Value.ToArray();
    }
}
