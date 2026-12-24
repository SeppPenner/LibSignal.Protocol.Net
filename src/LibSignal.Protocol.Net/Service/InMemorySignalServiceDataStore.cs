// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceAccountDataStore.java,
// app/src/main/java/org/thoughtcrime/securesms/database/OneTimePreKeyTable.kt and KyberPreKeyTable.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;

namespace LibSignal.Service;

/// <summary>Combines the account and optional phone-number stores for a client.</summary>
public sealed class InMemorySignalServiceDataStore : ISignalServiceDataStore
{
    /// <summary>Registers a store for the account and, optionally, a distinct phone number identity.</summary>
    public InMemorySignalServiceDataStore(Aci aci, ISignalServiceAccountDataStore aciStore,
        Pni? pni = null, ISignalServiceAccountDataStore? pniStore = null)
    {
        ArgumentNullException.ThrowIfNull(aciStore);
        if (pni.HasValue != (pniStore is not null) || ReferenceEquals(aciStore, pniStore))
            throw new ArgumentException("A phone number identity requires its own store.", nameof(pniStore));
        (Aci, AciStore, Pni, PniStore) = (aci, aciStore, pni, pniStore);
    }

    /// <inheritdoc/>
    public Aci Aci { get; }

    /// <inheritdoc/>
    public Pni? Pni { get; }

    /// <inheritdoc/>
    public ISignalServiceAccountDataStore AciStore { get; }

    /// <inheritdoc/>
    public ISignalServiceAccountDataStore? PniStore { get; }

    /// <inheritdoc/>
    public bool IsMultiDevice => AciStore.IsMultiDevice;

    /// <inheritdoc/>
    public ISignalServiceAccountDataStore Get(ServiceId account)
    {
        if (account == Aci.ToServiceId())
            return AciStore;
        if (account == Pni?.ToServiceId())
            return PniStore!;
        throw new KeyNotFoundException("No store for the local service identifier.");
    }
}

/// <summary>Stores local identities, sessions, prekeys and distribution state for one account in memory.</summary>
public sealed class InMemorySignalServiceAccountDataStore(IdentityKeyPair identity, uint registrationId)
    : ISignalServiceAccountDataStore
{
    private readonly InMemoryIdentityKeyStore identities = new(identity, registrationId);
    private readonly InMemorySessionStore sessions = new();
    private readonly InMemorySenderKeyStore senderKeys = new();
    private readonly object gate = new();
    private readonly OneTimeKeys<PreKeyRecord> preKeys = new(SignalProtocolError.InvalidPreKeyId);
    private readonly OneTimeKeys<KyberPreKeyRecord> kyberKeys = new(SignalProtocolError.InvalidKyberPreKeyId);
    private readonly Dictionary<uint, KyberPreKeyRecord> lastResort = [];
    private readonly InMemorySignedPreKeyStore signedKeys = new();
    private readonly HashSet<(uint KyberId, uint SignedId, PublicKey BaseKey)> usedLastResortKeys = [];
    private readonly Dictionary<Guid, HashSet<ProtocolAddress>> shared = [];
    private volatile bool multiDevice;

    /// <inheritdoc/>
    public bool IsMultiDevice { get => multiDevice; set => multiDevice = value; }

    /// <inheritdoc/>
    public Task<IdentityKeyPair> GetIdentityKeyPairAsync() => identities.GetIdentityKeyPairAsync();

    /// <inheritdoc/>
    public Task<uint> GetLocalRegistrationIdAsync() => identities.GetLocalRegistrationIdAsync();

    /// <inheritdoc/>
    public Task<IdentityChange> SaveIdentityAsync(ProtocolAddress address, IdentityKey identity) =>
        identities.SaveIdentityAsync(address, identity);

    /// <inheritdoc/>
    public Task<IdentityKey?> GetIdentityAsync(ProtocolAddress address) => identities.GetIdentityAsync(address);

    /// <inheritdoc/>
    public Task<bool> IsTrustedIdentityAsync(ProtocolAddress address, IdentityKey identity, IdentityDirection direction) =>
        identities.IsTrustedIdentityAsync(address, identity, direction);

    /// <inheritdoc/>
    public Task<PreKeyRecord> GetPreKeyAsync(uint id)
    {
        lock (gate)
            return preKeys.Get(id);
    }

    /// <inheritdoc/>
    public Task SavePreKeyAsync(uint id, PreKeyRecord record)
    {
        lock (gate)
            preKeys.Save(id, record);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task RemovePreKeyAsync(uint id)
    {
        lock (gate)
            preKeys.Remove(id);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task MarkOneTimeEcPreKeysStaleAsync(DateTimeOffset staleSince)
    {
        lock (gate)
            preKeys.MarkStale(staleSince);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task DeleteStaleOneTimeEcPreKeysAsync(DateTimeOffset threshold, int minimumCount)
    {
        lock (gate)
            preKeys.Prune(threshold, minimumCount);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<SignedPreKeyRecord> GetSignedPreKeyAsync(uint id) => signedKeys.GetSignedPreKeyAsync(id);

    /// <inheritdoc/>
    public Task SaveSignedPreKeyAsync(uint id, SignedPreKeyRecord record) => signedKeys.SaveSignedPreKeyAsync(id, record);

    /// <inheritdoc/>
    public Task<IReadOnlyList<SignedPreKeyRecord>> LoadSignedPreKeysAsync() => Task.FromResult(signedKeys.Snapshot());

    /// <inheritdoc/>
    public Task RemoveSignedPreKeyAsync(uint id)
    {
        signedKeys.Remove(id);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<KyberPreKeyRecord> GetKyberPreKeyAsync(uint id)
    {
        lock (gate)
            return lastResort.TryGetValue(id, out var record) ? Task.FromResult(record) : kyberKeys.Get(id);
    }

    /// <inheritdoc/>
    public Task SaveKyberPreKeyAsync(uint id, KyberPreKeyRecord record)
    {
        lock (gate)
        {
            RemoveLastResort(id);
            kyberKeys.Save(id, record);
        }
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task SaveLastResortKyberPreKeyAsync(uint id, KyberPreKeyRecord record)
    {
        lock (gate)
        {
            kyberKeys.Remove(id);
            if (lastResort.TryGetValue(id, out var existing) && !existing.Serialize().AsSpan().SequenceEqual(record.Serialize()))
                RemoveLastResort(id);
            lastResort[id] = record;
        }
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<IReadOnlyList<KyberPreKeyRecord>> LoadLastResortKyberPreKeysAsync()
    {
        lock (gate)
            return Task.FromResult<IReadOnlyList<KyberPreKeyRecord>>(lastResort.Values.ToArray());
    }

    /// <inheritdoc/>
    public Task RemoveKyberPreKeyAsync(uint id)
    {
        lock (gate)
        {
            kyberKeys.Remove(id);
            RemoveLastResort(id);
        }
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task MarkKyberPreKeyUsedAsync(uint id, uint signedPreKeyId, PublicKey baseKey)
    {
        lock (gate)
        {
            if (!lastResort.ContainsKey(id))
                kyberKeys.Remove(id);
            else if (!usedLastResortKeys.Add((id, signedPreKeyId, baseKey)))
                return Task.FromException(new SignalProtocolException(SignalProtocolError.InvalidMessage, "Reused base key."));
        }
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task MarkOneTimeKyberPreKeysStaleAsync(DateTimeOffset staleSince)
    {
        lock (gate)
            kyberKeys.MarkStale(staleSince);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task DeleteStaleOneTimeKyberPreKeysAsync(DateTimeOffset threshold, int minimumCount)
    {
        lock (gate)
            kyberKeys.Prune(threshold, minimumCount);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<SessionRecord?> LoadSessionAsync(ProtocolAddress address) => sessions.LoadSessionAsync(address);

    /// <inheritdoc/>
    public Task StoreSessionAsync(ProtocolAddress address, SessionRecord record) => sessions.StoreSessionAsync(address, record);

    /// <inheritdoc/>
    public Task ArchiveSessionAsync(ProtocolAddress address)
    {
        sessions.Archive(address);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<IReadOnlyDictionary<ProtocolAddress, SessionRecord>> LoadActiveSessionsAsync(
        IReadOnlyCollection<ServiceId> recipients, DateTimeOffset now) =>
        Task.FromResult(sessions.LoadActiveSessions(recipients.Select(recipient => recipient.ToString()).ToHashSet(StringComparer.Ordinal), now));

    /// <inheritdoc/>
    public Task<SenderKeyRecord?> LoadSenderKeyAsync(ProtocolAddress sender, Guid distributionId) =>
        senderKeys.LoadSenderKeyAsync(sender, distributionId);

    /// <inheritdoc/>
    public Task StoreSenderKeyAsync(ProtocolAddress sender, Guid distributionId, SenderKeyRecord record) =>
        senderKeys.StoreSenderKeyAsync(sender, distributionId, record);

    /// <inheritdoc/>
    public Task<IReadOnlySet<ProtocolAddress>> GetSenderKeySharedWithAsync(Guid distributionId)
    {
        lock (gate)
            return Task.FromResult<IReadOnlySet<ProtocolAddress>>(new HashSet<ProtocolAddress>(shared.GetValueOrDefault(distributionId) ?? []));
    }

    /// <inheritdoc/>
    public Task MarkSenderKeySharedWithAsync(Guid distributionId, IReadOnlyCollection<ProtocolAddress> addresses)
    {
        lock (gate)
        {
            if (!shared.TryGetValue(distributionId, out var known))
                shared.Add(distributionId, known = []);
            known.UnionWith(addresses);
        }
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task ClearSenderKeySharedWithAsync(IReadOnlyCollection<ProtocolAddress> addresses)
    {
        lock (gate)
        {
            foreach (var devices in shared.Values)
                devices.ExceptWith(addresses);
        }
        return Task.CompletedTask;
    }

    private void RemoveLastResort(uint id)
    {
        if (lastResort.Remove(id))
            usedLastResortKeys.RemoveWhere(entry => entry.KyberId == id);
    }

    private sealed class OneTimeKeys<T>(SignalProtocolError missing)
    {
        private readonly Dictionary<uint, (T Record, DateTimeOffset? StaleSince, long Order)> keys = [];
        private long sequence;

        internal Task<T> Get(uint id) => keys.TryGetValue(id, out var item) ? Task.FromResult(item.Record) :
            Task.FromException<T>(new SignalProtocolException(missing, $"Unknown prekey identifier {id}."));

        internal void Save(uint id, T record) => keys[id] = (record, null, sequence++);

        internal void Remove(uint id) => keys.Remove(id);

        internal void MarkStale(DateTimeOffset timestamp)
        {
            foreach (var pair in keys.Where(pair => pair.Value.StaleSince is null).ToArray())
                keys[pair.Key] = (pair.Value.Record, timestamp, pair.Value.Order);
        }

        internal void Prune(DateTimeOffset threshold, int keep)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(keep);
            var expired = keys.OrderByDescending(pair => pair.Value.StaleSince ?? DateTimeOffset.MaxValue)
                .ThenByDescending(pair => pair.Value.Order).Skip(keep)
                .Where(pair => pair.Value.StaleSince < threshold).Select(pair => pair.Key).ToArray();
            foreach (uint id in expired)
                keys.Remove(id);
        }
    }
}
