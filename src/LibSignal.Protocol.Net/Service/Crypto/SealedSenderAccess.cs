// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/ProfileCipher.java
// and api/SignalServiceMessageSender.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Crypto;

/// <summary>A recipient's 16-byte unidentified access key.</summary>
public sealed class UnidentifiedAccess
{
    /// <summary>Wraps the recipient's access key.</summary>
    public UnidentifiedAccess(ReadOnlySpan<byte> accessKey)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(accessKey.Length, 16, nameof(accessKey));
        AccessKey = ByteString.CopyFrom(accessKey);
    }

    /// <summary>The key used to authorize the anonymous send.</summary>
    public ByteString AccessKey { get; }

    /// <summary>Derives recipient authorization from the recipient's profile key.</summary>
    public static UnidentifiedAccess FromProfileKey(ProfileKey key) => new(key.DeriveAccessKey());

    /// <summary>Returns the verifier stored with encrypted profile fields.</summary>
    public byte[] GetVerifier()
    {
        Span<byte> zeros = stackalloc byte[32];
        zeros.Clear();
        return HMACSHA256.HashData(AccessKey.Span, zeros);
    }

    /// <summary>Converts to authorization for the libsignal-net anonymous chat methods.</summary>
    public SealedSendAuthorization ToAuthorization() => SealedSendAuthorization.WithAccessKey(AccessKey.Span);
}

/// <summary>Pairs a sender certificate for encryption with authorization for the anonymous service request.</summary>
/// <param name="SenderCertificate">The sender certificate embedded in sealed content.</param>
/// <param name="Authorization">Authorization for the recipient, story, or group send request.</param>
public sealed record SealedSenderAccess(SenderCertificate SenderCertificate, SealedSendAuthorization Authorization)
{
    /// <summary>Creates sealed sender access for a recipient with an unidentified access key.</summary>
    public static SealedSenderAccess ForRecipient(SenderCertificate certificate, UnidentifiedAccess access) =>
        new(certificate, access.ToAuthorization());

    /// <summary>Creates access with unrestricted recipient authorization.</summary>
    public static SealedSenderAccess Unrestricted(SenderCertificate certificate) => new(certificate, SealedSendAuthorization.Unrestricted);

    /// <summary>Creates access for anonymous story delivery.</summary>
    public static SealedSenderAccess ForStory(SenderCertificate certificate) => new(certificate, SealedSendAuthorization.Story);

    /// <summary>Creates access using a full group send token.</summary>
    public static SealedSenderAccess ForGroup(SenderCertificate certificate, GroupSendFullToken token) =>
        new(certificate, SealedSendAuthorization.WithGroupToken(token));
}
