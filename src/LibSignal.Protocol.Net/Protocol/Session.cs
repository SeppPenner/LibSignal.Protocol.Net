// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/session.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;

namespace LibSignal.Protocol;

/// <summary>Establishes a Signal session using the remote device's public prekey bundle.</summary>
public static class Session
{
    /// <summary>Verifies the prekey signatures, establishes a session and saves it to the supplied stores.</summary>
    public static async Task ProcessPreKeyBundleAsync(ProtocolAddress remoteAddress, ProtocolAddress localAddress,
        ISessionStore sessions, IIdentityKeyStore identities, PreKeyBundle bundle, DateTimeOffset now,
        RandomNumberGenerator? random = null)
    {
        using var operation = await StoreOperation.EnterAsync(sessions).ConfigureAwait(false);
        var remoteIdentity = bundle.IdentityKey;
        await RequireTrustAsync(identities, remoteAddress, remoteIdentity, IdentityDirection.Sending).ConfigureAwait(false);
        if (!remoteIdentity.PublicKey.VerifySignature(bundle.SignedPreKey.Serialize(), bundle.SignedPreKeySignature.Span) ||
            !remoteIdentity.PublicKey.VerifySignature(bundle.KyberPreKey.Serialize(), bundle.KyberPreKeySignature.Span))
            throw new SignalProtocolException(SignalProtocolError.SignatureValidationFailed, "Prekey signature failed verification.");

        var record = await sessions.LoadSessionAsync(remoteAddress).ConfigureAwait(false) ?? new SessionRecord();
        var baseKey = KeyPair.Generate(random);
        var localIdentity = await identities.GetIdentityKeyPairAsync().ConfigureAwait(false);
        var parameters = new InitiatorParameters(localIdentity, baseKey, remoteIdentity, bundle.SignedPreKey,
            bundle.SignedPreKey, bundle.KyberPreKey,
            localIdentity.IdentityKey.IsSameAccount(localAddress, remoteIdentity, remoteAddress), bundle.PreKey?.Key);
        var state = Ratchet.CreateInitiator(parameters, random);
        state.PendingPreKey = new SessionStructure.Types.PendingPreKey
        {
            BaseKey = ByteString.CopyFrom(baseKey.PublicKey.Serialize()),
            SignedPreKeyId = unchecked((int)bundle.SignedPreKeyId),
            Timestamp = (ulong)Math.Max(0, now.ToUnixTimeSeconds()),
        };
        if (bundle.PreKey is { } oneTime)
            state.PendingPreKey.PreKeyId = oneTime.Id;
        state.PendingKyberPreKey.PreKeyId = bundle.KyberPreKeyId;
        state.LocalRegistrationId = await identities.GetLocalRegistrationIdAsync().ConfigureAwait(false);
        state.RemoteRegistrationId = bundle.RegistrationId;
        await identities.SaveIdentityAsync(remoteAddress, remoteIdentity).ConfigureAwait(false);

        Tahini.OnInitiate(record, state);
        await sessions.StoreSessionAsync(remoteAddress, record).ConfigureAwait(false);
    }

    internal static async Task<SessionStructure> BuildPreKeySessionAsync(PreKeySignalMessage message,
        ProtocolAddress remote, ProtocolAddress local, IIdentityKeyStore identities, IPreKeyStore preKeys,
        ISignedPreKeyStore signedPreKeys, IKyberPreKeyStore kyberPreKeys)
    {
        await RequireTrustAsync(identities, remote, message.IdentityKey, IdentityDirection.Receiving).ConfigureAwait(false);
        if (message.MessageVersion == MessageEncoding.PreKyberVersion)
            throw InvalidMessage("X3DH is no longer supported.");

        var signed = (await signedPreKeys.GetSignedPreKeyAsync(message.SignedPreKeyId).ConfigureAwait(false)).KeyPair;
        uint kyberId = message.KyberPreKeyId ?? throw InvalidMessage("Missing PQ prekey identifier.");
        var kyber = (await kyberPreKeys.GetKyberPreKeyAsync(kyberId).ConfigureAwait(false)).KeyPair;
        var ciphertext = message.KyberCiphertext ?? throw InvalidMessage("Missing PQ ciphertext.");
        var oneTime = message.PreKeyId is uint id
            ? (await preKeys.GetPreKeyAsync(id).ConfigureAwait(false)).KeyPair : null;
        var identity = await identities.GetIdentityKeyPairAsync().ConfigureAwait(false);
        var parameters = new RecipientParameters(identity, signed, oneTime, kyber, message.IdentityKey,
            message.BaseKey, ciphertext, identity.IdentityKey.IsSameAccount(local, message.IdentityKey, remote));

        var state = Ratchet.CreateRecipient(parameters, signed);
        state.LocalRegistrationId = await identities.GetLocalRegistrationIdAsync().ConfigureAwait(false);
        state.RemoteRegistrationId = message.RegistrationId;
        return state;
    }

    internal static async Task RequireTrustAsync(IIdentityKeyStore identities, ProtocolAddress address, IdentityKey identity,
        IdentityDirection direction)
    {
        if (!await identities.IsTrustedIdentityAsync(address, identity, direction).ConfigureAwait(false))
            throw new SignalProtocolException(SignalProtocolError.UntrustedIdentity, $"Untrusted identity for {address}.");
    }

    internal static SignalProtocolException InvalidMessage(string message, Exception? inner = null) =>
        new(SignalProtocolError.InvalidMessage, message, inner);
}
