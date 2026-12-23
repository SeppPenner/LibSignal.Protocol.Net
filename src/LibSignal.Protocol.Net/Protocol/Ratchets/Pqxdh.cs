// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/pqxdh.rs and handshake.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Core;

namespace LibSignal.Protocol;

/// <summary>The initiator's local keys and the recipient's public PQXDH inputs.</summary>
/// <param name="OurIdentity">The local identity.</param>
/// <param name="OurEphemeralKey">The local ephemeral key pair.</param>
/// <param name="TheirIdentity">The recipient's public identity.</param>
/// <param name="TheirSignedPreKey">The recipient's signed Curve25519 prekey.</param>
/// <param name="TheirRatchetKey">The recipient's initial ratchet key.</param>
/// <param name="TheirKyberPreKey">The recipient's signed KEM prekey.</param>
/// <param name="SelfSession">Whether both local and remote addresses represent the same account.</param>
/// <param name="TheirOneTimePreKey">The optional recipient one-time Curve25519 prekey.</param>
public sealed record InitiatorParameters(IdentityKeyPair OurIdentity, KeyPair OurEphemeralKey, IdentityKey TheirIdentity,
    PublicKey TheirSignedPreKey, PublicKey TheirRatchetKey, KemPublicKey TheirKyberPreKey,
    bool SelfSession, PublicKey? TheirOneTimePreKey = null);

/// <summary>The recipient's private prekeys and the initiator's public PQXDH inputs.</summary>
/// <param name="OurIdentity">The local identity.</param>
/// <param name="OurSignedPreKey">The local signed Curve25519 prekey pair.</param>
/// <param name="OurOneTimePreKey">The optional local one-time Curve25519 prekey pair.</param>
/// <param name="OurKyberPreKey">The local signed KEM prekey pair.</param>
/// <param name="TheirIdentity">The initiator's public identity.</param>
/// <param name="TheirEphemeralKey">The initiator's ephemeral public key.</param>
/// <param name="TheirKyberCiphertext">The typed KEM ciphertext sent by the initiator.</param>
/// <param name="SelfSession">Whether both local and remote addresses represent the same account.</param>
public sealed record RecipientParameters(IdentityKeyPair OurIdentity, KeyPair OurSignedPreKey,
    KeyPair? OurOneTimePreKey, KemKeyPair OurKyberPreKey, IdentityKey TheirIdentity, PublicKey TheirEphemeralKey,
    ReadOnlyMemory<byte> TheirKyberCiphertext, bool SelfSession);

internal sealed record HandshakeKeys(byte[] Root, ChainKey Chain, byte[] PqKey);

internal sealed class Pqxdh : IHandshake<InitiatorParameters, RecipientParameters, byte[], HandshakeKeys>
{
    /// <inheritdoc/>
    public static (byte[] Message, HandshakeKeys Secret) Initiate(InitiatorParameters parameters,
        RandomNumberGenerator? random)
    {
        var ephemeral = parameters.OurEphemeralKey.PrivateKey;
        byte[] first = Agree(parameters.OurIdentity.PrivateKey, parameters.TheirSignedPreKey);
        byte[] second = Agree(ephemeral, parameters.TheirIdentity.PublicKey);
        byte[] third = Agree(ephemeral, parameters.TheirSignedPreKey);
        byte[]? oneTimeSecret = parameters.TheirOneTimePreKey is { } oneTime ? Agree(ephemeral, oneTime) : null;
        var (kemSecret, ciphertext) = parameters.TheirKyberPreKey.Encapsulate(random);
        var keys = Derive(first, second, third, oneTimeSecret, kemSecret);
        return (ciphertext, keys);
    }

    /// <inheritdoc/>
    public static HandshakeKeys Accept(RecipientParameters parameters)
    {
        var ephemeral = parameters.TheirEphemeralKey;
        if (!ephemeral.IsCanonical())
            throw new SignalProtocolException(SignalProtocolError.InvalidMessage, "Incoming base key is invalid.");

        var signed = parameters.OurSignedPreKey.PrivateKey;
        return Derive(Agree(signed, parameters.TheirIdentity.PublicKey), Agree(parameters.OurIdentity.PrivateKey, ephemeral),
            Agree(signed, ephemeral), parameters.OurOneTimePreKey is { } oneTime ? Agree(oneTime.PrivateKey, ephemeral) : null,
            parameters.OurKyberPreKey.SecretKey.Decapsulate(parameters.TheirKyberCiphertext.Span));
    }

    internal static byte[] Agree(PrivateKey local, PublicKey remote)
    {
        try
        {
            return local.CalculateAgreement(remote);
        }
        catch (CurveException exception)
        {
            throw SignalProtocolException.FromCurve(exception);
        }
    }

    private static HandshakeKeys Derive(byte[] first, byte[] second, byte[] third, byte[]? oneTime, byte[] kem)
    {
        Span<byte> input = stackalloc byte[192];
        input[..32].Fill(0xFF);
        first.CopyTo(input[32..64]);
        second.CopyTo(input[64..96]);
        third.CopyTo(input[96..128]);
        int kemOffset = 128;
        if (oneTime is not null)
        {
            oneTime.CopyTo(input[128..160]);
            kemOffset = 160;
            CryptographicOperations.ZeroMemory(oneTime);
        }

        kem.CopyTo(input[kemOffset..]);
        Span<byte> expanded = stackalloc byte[96];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, input[..(kemOffset + 32)], expanded, default,
            "WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024"u8);
        var keys = new HandshakeKeys(expanded[..32].ToArray(), new ChainKey(expanded[32..64].ToArray(), 0),
            expanded[64..].ToArray());
        CryptographicOperations.ZeroMemory(input);
        CryptographicOperations.ZeroMemory(expanded);
        CryptographicOperations.ZeroMemory(first);
        CryptographicOperations.ZeroMemory(second);
        CryptographicOperations.ZeroMemory(third);
        CryptographicOperations.ZeroMemory(kem);
        return keys;
    }
}
