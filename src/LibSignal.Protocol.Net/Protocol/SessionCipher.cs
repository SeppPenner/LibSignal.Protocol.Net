// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/session_management.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;

namespace LibSignal.Protocol;

/// <summary>The plaintext and authenticated identity recovered from a prekey message.</summary>
/// <param name="Plaintext">The decrypted message body.</param>
/// <param name="Sender">The sender's address.</param>
/// <param name="SenderIdentityKey">The sender's public identity.</param>
public sealed record PreKeyDecryptResult(byte[] Plaintext, ProtocolAddress Sender, IdentityKey SenderIdentityKey);

/// <summary>Encrypts and decrypts individual Signal messages and manages their session state.</summary>
public static class SessionCipher
{
    /// <summary>Establishes or refreshes a session from the remote device's prekey bundle.</summary>
    public static Task InitiateSessionAsync(ProtocolAddress remote, ProtocolAddress local, IProtocolStore store,
        PreKeyBundle bundle, DateTimeOffset now, RandomNumberGenerator? random = null) =>
        Session.ProcessPreKeyBundleAsync(remote, local, store, store, bundle, now, random);

    /// <summary>Encrypts a message, using a prekey envelope until the session is acknowledged.</summary>
    public static Task<CiphertextMessage> EncryptAsync(ReadOnlyMemory<byte> plaintext, ProtocolAddress remote,
        ProtocolAddress local, IProtocolStore store, DateTimeOffset now, RandomNumberGenerator? random = null) =>
        EncryptAsync(plaintext, remote, local, store, store, now, random);

    /// <summary>Encrypts a message using separate session and identity stores.</summary>
    public static async Task<CiphertextMessage> EncryptAsync(ReadOnlyMemory<byte> plaintext, ProtocolAddress remote,
        ProtocolAddress local, ISessionStore sessions, IIdentityKeyStore identities, DateTimeOffset now,
        RandomNumberGenerator? random = null)
    {
        using var operation = await StoreOperation.EnterAsync(sessions).ConfigureAwait(false);
        var record = await sessions.LoadSessionAsync(remote).ConfigureAwait(false) ?? throw MissingSession(remote, "encrypt");
        var state = record.Active ?? throw MissingSession(remote, "encrypt");
        var identity = SessionState.RemoteIdentity(state) ?? throw SessionState.Invalid("Missing remote identity.");
        CiphertextMessage result;
        if (state.PendingPreKey is { } pending)
        {
            var baseKey = ReadPendingBaseKey(pending);
            if (SessionState.IsStale(state, now))
                throw MissingSession(remote, "encrypt");
            var pq = state.PendingKyberPreKey;
            var payload = pq is null ? null : new KyberPayload(pq.PreKeyId, pq.Ciphertext.Span);
            var inner = TripleRatchet.Encrypt(state, plaintext.Span, (local, remote), random);
            result = PreKeySignalMessage.Create(inner.MessageVersion, state.LocalRegistrationId,
                pending.HasPreKeyId ? pending.PreKeyId : null, unchecked((uint)pending.SignedPreKeyId), payload,
                baseKey, SessionState.LocalIdentity(state), inner);
        }
        else
        {
            result = TripleRatchet.Encrypt(state, plaintext.Span, null, random);
        }

        await Session.RequireTrustAsync(identities, remote, identity, IdentityDirection.Sending).ConfigureAwait(false);
        await identities.SaveIdentityAsync(remote, identity).ConfigureAwait(false);
        Tahini.OnSend(record);
        await sessions.StoreSessionAsync(remote, record).ConfigureAwait(false);
        return result;
    }

    /// <summary>Authenticates and decrypts a regular or prekey session message.</summary>
    public static Task<byte[]> DecryptAsync(CiphertextMessage ciphertext, ProtocolAddress remote,
        ProtocolAddress local, IProtocolStore store, RandomNumberGenerator? random = null) =>
        DecryptAsync(ciphertext, remote, local, store, store, store, store, store, random);

    /// <summary>Authenticates and decrypts a regular or prekey message using separate stores.</summary>
    public static async Task<byte[]> DecryptAsync(CiphertextMessage ciphertext, ProtocolAddress remote,
        ProtocolAddress local, ISessionStore sessions, IIdentityKeyStore identities, IPreKeyStore preKeys,
        ISignedPreKeyStore signedPreKeys, IKyberPreKeyStore kyberPreKeys, RandomNumberGenerator? random = null) =>
        ciphertext switch
        {
            SignalMessage regular => await DecryptSignalAsync(regular, remote, local, sessions, identities, random)
                .ConfigureAwait(false),
            PreKeySignalMessage preKey => (await DecryptPreKeyAsync(preKey, remote, local, sessions, identities, preKeys,
                signedPreKeys, kyberPreKeys, random).ConfigureAwait(false)).Plaintext,
            _ => throw new SignalProtocolException(SignalProtocolError.InvalidArgument,
                $"Cannot decrypt a {ciphertext.MessageType} message with a session."),
        };

    /// <summary>Decrypts a prekey message and returns the authenticated sender identity.</summary>
    public static async Task<PreKeyDecryptResult> DecryptPreKeyAsync(PreKeySignalMessage ciphertext,
        ProtocolAddress remote, ProtocolAddress local, ISessionStore sessions, IIdentityKeyStore identities,
        IPreKeyStore preKeys, ISignedPreKeyStore signedPreKeys, IKyberPreKeyStore kyberPreKeys,
        RandomNumberGenerator? random = null)
    {
        using var operation = await StoreOperation.EnterAsync(sessions).ConfigureAwait(false);
        var record = await sessions.LoadSessionAsync(remote).ConfigureAwait(false) ?? new SessionRecord();
        byte[] baseKey = ciphertext.BaseKey.Serialize();
        if (record.FindSession(baseKey) is int index)
        {
            var state = index < 0 ? record.Active!.Clone() : record.ReadArchived(index);
            if (!Tahini.MayMatchRetransmittedInitiation(state))
                throw Session.InvalidMessage("Prekey message references a locally initiated session.");
            var identity = SessionState.RemoteIdentity(state);
            if (identity is null || identity != ciphertext.IdentityKey)
                throw Session.InvalidMessage("Remote identity differs from the previously established session.");

            byte[] plaintext;
            try
            {
                plaintext = TripleRatchet.Decrypt(state, remote, local, ciphertext.Message, random);
            }
            catch (SignalProtocolException exception) when (exception.Error is not
                (SignalProtocolError.DuplicatedMessage or SignalProtocolError.UnrecognizedMessageVersion))
            {
                throw Session.InvalidMessage("Prekey decryption failed.", exception);
            }

            await ConfirmReceivedIdentityAsync(identities, remote, identity, index < 0).ConfigureAwait(false);
            ApplyReceived(record, index, state);
            await sessions.StoreSessionAsync(remote, record).ConfigureAwait(false);
            return new(plaintext, remote, identity);
        }

        var candidate = await Session.BuildPreKeySessionAsync(ciphertext, remote, local, identities, preKeys,
            signedPreKeys, kyberPreKeys).ConfigureAwait(false);
        bool active = Tahini.IncomingBecomesActive(record, baseKey, ciphertext.IdentityKey);
        byte[] decrypted;
        try
        {
            decrypted = TripleRatchet.Decrypt(candidate, remote, local, ciphertext.Message, random);
        }
        catch (SignalProtocolException exception)
        {
            throw Session.InvalidMessage("Prekey decryption failed.", exception);
        }
        Tahini.CommitReceivedInitiation(record, candidate, active);
        if (ciphertext.KyberPreKeyId is uint kyberId)
            await kyberPreKeys.MarkKyberPreKeyUsedAsync(kyberId, ciphertext.SignedPreKeyId, ciphertext.BaseKey)
                .ConfigureAwait(false);

        // Once the base key is spent, attempt every remaining write and propagate the first failure.
        ExceptionDispatchInfo? failure = null;
        try
        {
            await identities.SaveIdentityAsync(remote, ciphertext.IdentityKey).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            failure = ExceptionDispatchInfo.Capture(exception);
        }
        try
        {
            await sessions.StoreSessionAsync(remote, record).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            failure ??= ExceptionDispatchInfo.Capture(exception);
        }
        if (ciphertext.PreKeyId is uint oneTimeId)
        {
            try
            {
                await preKeys.RemovePreKeyAsync(oneTimeId).ConfigureAwait(false);
            }
            catch (Exception exception)
            {
                failure ??= ExceptionDispatchInfo.Capture(exception);
            }
        }
        failure?.Throw();
        return new(decrypted, remote, ciphertext.IdentityKey);
    }

    /// <summary>Decrypts against the active session, then tries archived sessions without promoting them.</summary>
    public static async Task<byte[]> DecryptSignalAsync(SignalMessage ciphertext, ProtocolAddress remote,
        ProtocolAddress local, ISessionStore sessions, IIdentityKeyStore identities, RandomNumberGenerator? random = null)
    {
        using var operation = await StoreOperation.EnterAsync(sessions).ConfigureAwait(false);
        var record = await sessions.LoadSessionAsync(remote).ConfigureAwait(false) ?? throw MissingSession(remote, "decrypt");
        var (plaintext, index, state) = TryDecryptSessions(record, ciphertext, remote, local, random);
        var identity = SessionState.RemoteIdentity(state) ?? throw SessionState.Invalid("Missing remote identity.");
        ApplyReceived(record, index, state);
        await ConfirmReceivedIdentityAsync(identities, remote, identity, index < 0).ConfigureAwait(false);
        await sessions.StoreSessionAsync(remote, record).ConfigureAwait(false);
        return plaintext;
    }

    private static (byte[] Plaintext, int Index, SessionStructure State) TryDecryptSessions(SessionRecord record,
        SignalMessage ciphertext, ProtocolAddress remote, ProtocolAddress local, RandomNumberGenerator? random)
    {
        SignalProtocolException? firstFailure = null;
        for (int index = -1; index < record.ArchivedSessionCount; index++)
        {
            try
            {
                var state = index < 0 ? record.Active?.Clone() : record.ReadArchived(index);
                if (state is not null)
                    return (TripleRatchet.Decrypt(state, remote, local, ciphertext, random), index, state);
            }
            catch (SignalProtocolException exception) when (exception.Error != SignalProtocolError.DuplicatedMessage)
            {
                firstFailure ??= exception;
            }
        }
        throw Session.InvalidMessage("Signal message decryption failed.", firstFailure);
    }

    private static void ApplyReceived(SessionRecord record, int index, SessionStructure state)
    {
        Tahini.OnReceiveSessionState(state);
        if (index < 0)
            record.Active = state;
        else
            record.UpdateArchived(index, state);
        Tahini.OnReceive(record, index < 0);
    }

    private static async Task ConfirmReceivedIdentityAsync(IIdentityKeyStore identities, ProtocolAddress remote,
        IdentityKey identity, bool active)
    {
        await Session.RequireTrustAsync(identities, remote, identity, IdentityDirection.Receiving).ConfigureAwait(false);
        if (active)
            await identities.SaveIdentityAsync(remote, identity).ConfigureAwait(false);
        else
            await identities.RecordReceivedIdentityAsync(remote, identity).ConfigureAwait(false);
    }

    private static PublicKey ReadPendingBaseKey(SessionStructure.Types.PendingPreKey pending)
    {
        try
        {
            return PublicKey.Deserialize(pending.BaseKey.Span);
        }
        catch (CurveException exception)
        {
            throw SessionState.Invalid("Invalid pending base key.", exception);
        }
    }

    private static SignalProtocolException MissingSession(ProtocolAddress remote, string operation) =>
        new(SignalProtocolError.SessionNotFound, $"No session with {remote} for {operation}.");
}
