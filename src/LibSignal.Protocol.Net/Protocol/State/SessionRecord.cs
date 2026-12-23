// Copyright 2020-2023 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/state/session.rs and consts.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;
using Chain = LibSignal.Protocol.Proto.Storage.SessionStructure.Types.Chain;

namespace LibSignal.Protocol;

/// <summary>Requirements for reusing a session for outgoing messages.</summary>
[Flags]
public enum SessionUsabilityRequirements
{
    /// <summary>Requires a sender chain.</summary>
    None = 0,
    /// <summary>Requires that an unacknowledged session has not expired.</summary>
    NotStale = 1,
    /// <summary>Requires a session established using PQXDH.</summary>
    EstablishedWithPqxdh = 2,
    /// <summary>Requires a post-quantum ratchet state.</summary>
    Spqr = 4,
}

/// <summary>The active and archived sessions for a remote device.</summary>
public sealed class SessionRecord
{
    private readonly RecordStructure record;

    /// <summary>Creates an empty session record.</summary>
    public SessionRecord() : this(new RecordStructure { Tahini = new TahiniSessionManagementState() }) { }

    private SessionRecord(RecordStructure record) => this.record = record;

    /// <summary>Returns the libsignal storage encoding of the record.</summary>
    public byte[] Serialize() => record.ToByteArray();

    /// <summary>Reads a session record in libsignal storage format.</summary>
    public static SessionRecord Deserialize(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return new(RecordStructure.Parser.ParseFrom(bytes));
        }
        catch (InvalidProtocolBufferException exception)
        {
            throw SessionState.Invalid("Failed to decode session record protobuf.", exception);
        }
    }

    /// <summary>Gets the number of archived sessions.</summary>
    public int ArchivedSessionCount => record.PreviousSessions.Count;

    /// <summary>Gets the current post-quantum ratchet state, if there is an active session.</summary>
    public ReadOnlyMemory<byte>? CurrentPqState => Active?.PqRatchetState.Memory;

    /// <summary>Gets the registration identifier of the active remote device.</summary>
    public uint RemoteRegistrationId => RequireActive().RemoteRegistrationId;

    /// <summary>Gets the local registration identifier of the active session.</summary>
    public uint LocalRegistrationId => RequireActive().LocalRegistrationId;

    /// <summary>Gets the active session version.</summary>
    public uint SessionVersion => SessionState.Version(RequireActive());

    /// <summary>Gets the local identity as encoded for the active session.</summary>
    public byte[] LocalIdentityKeyBytes => SessionState.LocalIdentity(RequireActive()).Serialize();

    /// <summary>Gets the optional remote identity as encoded for the active session.</summary>
    public byte[]? RemoteIdentityKeyBytes => SessionState.RemoteIdentity(RequireActive())?.Serialize();

    /// <summary>Gets the ephemeral base key that identifies the active session.</summary>
    public ReadOnlyMemory<byte> AliceBaseKey => RequireActive().AliceBaseKey.Memory;

    /// <summary>Gets the typed KEM ciphertext of an unacknowledged initiation.</summary>
    public ReadOnlyMemory<byte>? KyberCiphertext => RequireActive().PendingKyberPreKey?.Ciphertext.Memory;

    /// <summary>Checks whether the active sender chain satisfies the given requirements.</summary>
    public bool HasUsableSenderChain(DateTimeOffset now, SessionUsabilityRequirements requirements) =>
        Active is { SenderChain: not null } active &&
        (!requirements.HasFlag(SessionUsabilityRequirements.NotStale) || !SessionState.IsStale(active, now)) &&
        (!requirements.HasFlag(SessionUsabilityRequirements.EstablishedWithPqxdh) ||
            SessionState.Version(active) > MessageEncoding.PreKyberVersion) &&
        (!requirements.HasFlag(SessionUsabilityRequirements.Spqr) || !active.PqRatchetState.IsEmpty);

    /// <summary>Returns the chain key for the specified remote ratchet key if present.</summary>
    public byte[]? GetReceiverChainKeyBytes(PublicKey sender) =>
        SessionState.FindReceiverChain(RequireActive(), sender) is Chain chain ? SessionState.ChainKeyBytes(chain) : null;

    /// <summary>Returns the chain key for the active sender chain.</summary>
    public byte[] GetSenderChainKeyBytes() => SessionState.ChainKeyBytes(SessionState.SenderChain(RequireActive()));

    /// <summary>Checks whether the active sender ratchet key equals the specified key.</summary>
    public bool CurrentRatchetKeyMatches(PublicKey key) => Active is { } active &&
        SessionState.RatchetPublicKey(SessionState.SenderChain(active)).Equals(key);

    /// <summary>Moves the current session to the archive and clears the active slot.</summary>
    public void ArchiveCurrentState()
    {
        if (Active is not { } current)
            return;
        Archive(current);
        Active = null;
    }

    internal SessionStructure? Active
    {
        get => record.CurrentSession;
        set => record.CurrentSession = value;
    }

    internal TahiniSessionManagementState? TahiniState => record.Tahini;

    internal TahiniSessionManagementState EnsureTahini() => record.Tahini ??= new TahiniSessionManagementState();

    internal SessionRecord Clone() => new(record.Clone());

    internal void ReplaceActive(SessionStructure state)
    {
        ArchiveCurrentState();
        Active = state;
    }

    internal void Archive(SessionStructure state)
    {
        while (ArchivedSessionCount >= ProtocolLimits.MaxArchivedSessions)
            record.PreviousSessions.RemoveAt(ArchivedSessionCount - 1);
        SessionState.ClearPending(state);
        record.PreviousSessions.Insert(0, state.ToByteString());
    }

    internal SessionStructure ReadArchived(int index)
    {
        try
        {
            return SessionStructure.Parser.ParseFrom(record.PreviousSessions[index]);
        }
        catch (InvalidProtocolBufferException exception)
        {
            throw SessionState.Invalid("Failed to decode archived session protobuf.", exception);
        }
    }

    internal void UpdateArchived(int index, SessionStructure session) => record.PreviousSessions[index] = session.ToByteString();

    // -1 is the active slot, nonnegative indices refer to archived sessions.
    internal int? FindSession(ReadOnlySpan<byte> id)
    {
        if (Active is { } active && CryptographicOperations.FixedTimeEquals(id, active.AliceBaseKey.Span))
            return -1;
        for (int i = 0; i < ArchivedSessionCount; i++)
        {
            if (CryptographicOperations.FixedTimeEquals(id, ReadArchived(i).AliceBaseKey.Span))
                return i;
        }
        return null;
    }

    private SessionStructure RequireActive() => Active ??
        throw new SignalProtocolException(SignalProtocolError.SessionNotFound, "No active session.");
}

internal static class SessionState
{
    internal static uint Version(SessionStructure state) => state.SessionVersion == 0 ? 2 : state.SessionVersion;

    internal static IdentityKey LocalIdentity(SessionStructure state) => ReadIdentity(state.LocalIdentityPublic, "local");

    internal static IdentityKey? RemoteIdentity(SessionStructure state) =>
        state.RemoteIdentityPublic.IsEmpty ? null : ReadIdentity(state.RemoteIdentityPublic, "remote");

    internal static Chain SenderChain(SessionStructure state) =>
        state.SenderChain ?? throw Invalid("Missing sender chain.");

    internal static PublicKey RatchetPublicKey(Chain chain)
    {
        try
        {
            return PublicKey.Deserialize(chain.SenderRatchetKey.Span);
        }
        catch (CurveException exception)
        {
            throw Invalid("Invalid ratchet public key.", exception);
        }
    }

    internal static Chain? FindReceiverChain(SessionStructure state, PublicKey sender)
    {
        foreach (var chain in state.ReceiverChains)
        {
            if (RatchetPublicKey(chain).Equals(sender))
                return chain;
        }
        return null;
    }

    internal static byte[] ChainKeyBytes(Chain chain) =>
        chain.ChainKey is { Key.Length: 32 } key ? key.Key.ToByteArray() : throw Invalid("Invalid chain key.");

    internal static bool IsStale(SessionStructure state, DateTimeOffset now) =>
        state.PendingPreKey is { } pending && now.ToUnixTimeMilliseconds() > 0 &&
        (ulong)now.ToUnixTimeMilliseconds() / 1000 >= ProtocolLimits.MaxUnacknowledgedSessionAgeSeconds &&
        (ulong)now.ToUnixTimeMilliseconds() - ProtocolLimits.MaxUnacknowledgedSessionAgeSeconds * 1000 > 0 &&
        pending.Timestamp <= ((ulong)now.ToUnixTimeMilliseconds() -
            ProtocolLimits.MaxUnacknowledgedSessionAgeSeconds * 1000 - 1) / 1000;

    internal static void ClearPending(SessionStructure state)
    {
        state.PendingPreKey = null;
        state.PendingKyberPreKey = null;
    }

    internal static SignalProtocolException Invalid(string message, Exception? inner = null) =>
        new(SignalProtocolError.InvalidSessionStructure, message, inner);

    private static IdentityKey ReadIdentity(ByteString key, string kind)
    {
        try
        {
            return IdentityKey.Deserialize(key.Span);
        }
        catch (SignalProtocolException exception)
        {
            throw Invalid($"Invalid {kind} identity key.", exception);
        }
    }
}

internal static class ProtocolLimits
{
    internal const uint MaxForwardJumps = 25_000;
    internal const int MaxMessageKeys = 2000;
    internal const int MaxReceiverChains = 5;
    internal const int MaxArchivedSessions = 3;
    internal const int MaxSenderKeyStates = 5;
    internal const ulong MaxUnacknowledgedSessionAgeSeconds = 30 * 24 * 60 * 60;
}
