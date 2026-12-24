// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/storage/inmem.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using LibSignal.Core;

namespace LibSignal.Protocol;

/// <summary>An in-memory identity store using trust on first use.</summary>
public sealed class InMemoryIdentityKeyStore : IIdentityKeyStore
{
    private readonly object gate = new();
    private readonly Dictionary<ProtocolAddress, IdentityKey> identities = new();
    private readonly IdentityKeyPair identity;
    private readonly uint registrationId;

    /// <summary>Associates a local identity and registration identifier with this store.</summary>
    public InMemoryIdentityKeyStore(IdentityKeyPair identity, uint registrationId)
    {
        this.identity = identity;
        this.registrationId = registrationId;
    }

    /// <inheritdoc/>
    public Task<IdentityKeyPair> GetIdentityKeyPairAsync() => Task.FromResult(identity);

    /// <inheritdoc/>
    public Task<uint> GetLocalRegistrationIdAsync() => Task.FromResult(registrationId);

    /// <inheritdoc/>
    public Task<IdentityChange> SaveIdentityAsync(ProtocolAddress address, IdentityKey identity)
    {
        lock (gate)
        {
            bool changed = identities.TryGetValue(address, out var previous) && previous != identity;
            identities[address] = identity;
            return Task.FromResult(changed ? IdentityChange.ReplacedExisting : IdentityChange.NewOrUnchanged);
        }
    }

    /// <inheritdoc/>
    public Task<bool> IsTrustedIdentityAsync(ProtocolAddress address, IdentityKey identity, IdentityDirection direction)
    {
        lock (gate)
            return Task.FromResult(!identities.TryGetValue(address, out var known) || known == identity);
    }

    /// <inheritdoc/>
    public Task<IdentityKey?> GetIdentityAsync(ProtocolAddress address)
    {
        lock (gate)
            return Task.FromResult(identities.GetValueOrDefault(address));
    }
}

/// <summary>An in-memory store for one-time Curve25519 prekeys.</summary>
public sealed class InMemoryPreKeyStore : IPreKeyStore
{
    private readonly ConcurrentDictionary<uint, PreKeyRecord> records = new();

    /// <summary>Gets the identifiers of the stored keys.</summary>
    public IReadOnlyCollection<uint> KeyIds => records.Keys.ToArray();

    /// <inheritdoc/>
    public Task<PreKeyRecord> GetPreKeyAsync(uint id) => records.TryGetValue(id, out var record)
        ? Task.FromResult(record)
        : Task.FromException<PreKeyRecord>(new SignalProtocolException(SignalProtocolError.InvalidPreKeyId,
            $"Unknown prekey identifier {id}."));

    /// <inheritdoc/>
    public Task SavePreKeyAsync(uint id, PreKeyRecord record)
    {
        records[id] = record;
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task RemovePreKeyAsync(uint id)
    {
        records.TryRemove(id, out _);
        return Task.CompletedTask;
    }
}

/// <summary>An in-memory store for signed Curve25519 prekeys.</summary>
public sealed class InMemorySignedPreKeyStore : ISignedPreKeyStore
{
    private readonly ConcurrentDictionary<uint, SignedPreKeyRecord> records = new();

    /// <summary>Gets the identifiers of the stored keys.</summary>
    public IReadOnlyCollection<uint> KeyIds => records.Keys.ToArray();

    /// <inheritdoc/>
    public Task<SignedPreKeyRecord> GetSignedPreKeyAsync(uint id) => records.TryGetValue(id, out var record)
        ? Task.FromResult(record)
        : Task.FromException<SignedPreKeyRecord>(new SignalProtocolException(SignalProtocolError.InvalidSignedPreKeyId,
            $"Unknown prekey identifier {id}."));

    /// <inheritdoc/>
    public Task SaveSignedPreKeyAsync(uint id, SignedPreKeyRecord record)
    {
        records[id] = record;
        return Task.CompletedTask;
    }

    internal IReadOnlyList<SignedPreKeyRecord> Snapshot() => records.Values.ToArray();

    internal void Remove(uint id) => records.TryRemove(id, out _);
}

/// <summary>An in-memory store for signed KEM prekeys.</summary>
public sealed class InMemoryKyberPreKeyStore : IKyberPreKeyStore
{
    private readonly ConcurrentDictionary<uint, KyberPreKeyRecord> records = new();
    private readonly ConcurrentDictionary<(uint Id, uint SignedPreKeyId, PublicKey BaseKey), byte> used = new();

    /// <summary>Gets the identifiers of the stored keys.</summary>
    public IReadOnlyCollection<uint> KeyIds => records.Keys.ToArray();

    /// <inheritdoc/>
    public Task<KyberPreKeyRecord> GetKyberPreKeyAsync(uint id) => records.TryGetValue(id, out var record)
        ? Task.FromResult(record)
        : Task.FromException<KyberPreKeyRecord>(new SignalProtocolException(SignalProtocolError.InvalidKyberPreKeyId,
            $"Unknown prekey identifier {id}."));

    /// <inheritdoc/>
    public Task SaveKyberPreKeyAsync(uint id, KyberPreKeyRecord record)
    {
        records[id] = record;
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task MarkKyberPreKeyUsedAsync(uint id, uint signedPreKeyId, PublicKey baseKey) =>
        used.TryAdd((id, signedPreKeyId, baseKey), 0) ? Task.CompletedTask :
            Task.FromException(new SignalProtocolException(SignalProtocolError.InvalidMessage, "Reused base key."));
}

/// <summary>An in-memory session store that snapshots records on read and write.</summary>
public sealed class InMemorySessionStore : ISessionStore
{
    private readonly ConcurrentDictionary<ProtocolAddress, SessionRecord> sessions = new();

    /// <inheritdoc/>
    public Task<SessionRecord?> LoadSessionAsync(ProtocolAddress address) =>
        Task.FromResult(sessions.TryGetValue(address, out var record) ? record.Clone() : null);

    /// <inheritdoc/>
    public Task StoreSessionAsync(ProtocolAddress address, SessionRecord record)
    {
        sessions[address] = record.Clone();
        return Task.CompletedTask;
    }

    /// <summary>Loads all requested sessions or fails if any of them are missing.</summary>
    public IReadOnlyList<SessionRecord> LoadExistingSessions(IEnumerable<ProtocolAddress> addresses) =>
        addresses.Select(address => sessions.TryGetValue(address, out var record) ? record.Clone() :
            throw new SignalProtocolException(SignalProtocolError.SessionNotFound, $"No session with {address}.")).ToArray();

    internal IReadOnlyDictionary<ProtocolAddress, SessionRecord> LoadActiveSessions(
        IReadOnlySet<string> recipients, DateTimeOffset now) =>
        sessions.Where(pair => recipients.Contains(pair.Key.Name) &&
                pair.Value.HasUsableSenderChain(now, SessionUsabilityRequirements.NotStale))
            .ToDictionary(pair => pair.Key, pair => pair.Value.Clone());

    internal void Archive(ProtocolAddress address)
    {
        while (sessions.TryGetValue(address, out var current))
        {
            var archived = current.Clone();
            archived.ArchiveCurrentState();
            if (sessions.TryUpdate(address, archived, current))
                return;
        }
    }
}

/// <summary>An in-memory sender key store that snapshots records on read and write.</summary>
public sealed class InMemorySenderKeyStore : ISenderKeyStore
{
    private readonly ConcurrentDictionary<(ProtocolAddress Sender, Guid DistributionId), SenderKeyRecord> records = new();

    /// <inheritdoc/>
    public Task<SenderKeyRecord?> LoadSenderKeyAsync(ProtocolAddress sender, Guid distributionId) =>
        Task.FromResult(records.TryGetValue((sender, distributionId), out var record) ? record.Clone() : null);

    /// <inheritdoc/>
    public Task StoreSenderKeyAsync(ProtocolAddress sender, Guid distributionId, SenderKeyRecord record)
    {
        records[(sender, distributionId)] = record.Clone();
        return Task.CompletedTask;
    }
}

/// <summary>Combines the in-memory stores for an individual Signal device.</summary>
public sealed class InMemoryProtocolStore : IProtocolStore, ISenderKeyStore
{
    /// <summary>Creates stores for the specified local identity and registration identifier.</summary>
    public InMemoryProtocolStore(IdentityKeyPair identity, uint registrationId) =>
        IdentityKeyStore = new InMemoryIdentityKeyStore(identity, registrationId);

    /// <summary>Gets the in-memory store for local and trusted remote identities.</summary>
    public InMemoryIdentityKeyStore IdentityKeyStore { get; }

    /// <inheritdoc/>
    public Task<IdentityKeyPair> GetIdentityKeyPairAsync() => IdentityKeyStore.GetIdentityKeyPairAsync();

    /// <inheritdoc/>
    public Task<uint> GetLocalRegistrationIdAsync() => IdentityKeyStore.GetLocalRegistrationIdAsync();

    /// <inheritdoc/>
    public Task<IdentityChange> SaveIdentityAsync(ProtocolAddress address, IdentityKey identity) => IdentityKeyStore.SaveIdentityAsync(address, identity);

    /// <inheritdoc/>
    public Task<bool> IsTrustedIdentityAsync(ProtocolAddress address, IdentityKey identity, IdentityDirection direction) => IdentityKeyStore.IsTrustedIdentityAsync(address, identity, direction);

    /// <inheritdoc/>
    public Task<IdentityKey?> GetIdentityAsync(ProtocolAddress address) => IdentityKeyStore.GetIdentityAsync(address);

    /// <inheritdoc/>
    public Task RecordReceivedIdentityAsync(ProtocolAddress address, IdentityKey identity) => Task.CompletedTask;

    /// <summary>Gets the in-memory store for one-time Curve25519 prekeys.</summary>
    public InMemoryPreKeyStore PreKeyStore { get; } = new();

    /// <inheritdoc/>
    public Task<PreKeyRecord> GetPreKeyAsync(uint id) => PreKeyStore.GetPreKeyAsync(id);

    /// <inheritdoc/>
    public Task SavePreKeyAsync(uint id, PreKeyRecord record) => PreKeyStore.SavePreKeyAsync(id, record);

    /// <inheritdoc/>
    public Task RemovePreKeyAsync(uint id) => PreKeyStore.RemovePreKeyAsync(id);

    /// <summary>Gets the in-memory store for signed Curve25519 prekeys.</summary>
    public InMemorySignedPreKeyStore SignedPreKeyStore { get; } = new();

    /// <inheritdoc/>
    public Task<SignedPreKeyRecord> GetSignedPreKeyAsync(uint id) => SignedPreKeyStore.GetSignedPreKeyAsync(id);

    /// <inheritdoc/>
    public Task SaveSignedPreKeyAsync(uint id, SignedPreKeyRecord record) => SignedPreKeyStore.SaveSignedPreKeyAsync(id, record);

    /// <summary>Gets the in-memory store for signed KEM prekeys.</summary>
    public InMemoryKyberPreKeyStore KyberPreKeyStore { get; } = new();

    /// <inheritdoc/>
    public Task<KyberPreKeyRecord> GetKyberPreKeyAsync(uint id) => KyberPreKeyStore.GetKyberPreKeyAsync(id);

    /// <inheritdoc/>
    public Task SaveKyberPreKeyAsync(uint id, KyberPreKeyRecord record) => KyberPreKeyStore.SaveKyberPreKeyAsync(id, record);

    /// <inheritdoc/>
    public Task MarkKyberPreKeyUsedAsync(uint id, uint signedPreKeyId, PublicKey baseKey) => KyberPreKeyStore.MarkKyberPreKeyUsedAsync(id, signedPreKeyId, baseKey);

    /// <summary>Gets the in-memory store for remote device sessions.</summary>
    public InMemorySessionStore SessionStore { get; } = new();

    /// <inheritdoc/>
    public Task<SessionRecord?> LoadSessionAsync(ProtocolAddress address) => SessionStore.LoadSessionAsync(address);

    /// <inheritdoc/>
    public Task StoreSessionAsync(ProtocolAddress address, SessionRecord record) => SessionStore.StoreSessionAsync(address, record);

    /// <summary>Gets the in-memory store for group sender keys.</summary>
    public InMemorySenderKeyStore SenderKeyStore { get; } = new();

    /// <inheritdoc/>
    public Task<SenderKeyRecord?> LoadSenderKeyAsync(ProtocolAddress sender, Guid distributionId) => SenderKeyStore.LoadSenderKeyAsync(sender, distributionId);

    /// <inheritdoc/>
    public Task StoreSenderKeyAsync(ProtocolAddress sender, Guid distributionId, SenderKeyRecord record) => SenderKeyStore.StoreSenderKeyAsync(sender, distributionId, record);
}
