// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/test-support/src/client_stores.rs (libsignal v0.110.0).

#nullable enable

using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using LibSignal.Core;

namespace LibSignal.Protocol.Net.Tests.Protocol;

internal sealed class ClientSessionStore : ISessionStore
{
    private readonly Dictionary<ProtocolAddress, byte[]> sessions = new();

    internal IEnumerable<ProtocolAddress> Addresses => sessions.Keys.ToArray();

    /// <inheritdoc/>
    public Task<SessionRecord?> LoadSessionAsync(ProtocolAddress address) =>
        Task.FromResult(sessions.TryGetValue(address, out byte[]? bytes) ? SessionRecord.Deserialize(bytes) : null);

    /// <inheritdoc/>
    public Task StoreSessionAsync(ProtocolAddress address, SessionRecord record)
    {
        sessions[address] = record.Serialize();
        return Task.CompletedTask;
    }
}

internal sealed class ClientIdentityStore(string behavior, ProtocolAddress localAddress, IdentityKeyPair keyPair,
    ClientSessionStore sessions) : IIdentityKeyStore
{
    private readonly Dictionary<string, StoredIdentity> identities = new();
    internal int SaveCalls { get; private set; }
    internal int SafetyNumberChanges { get; private set; }

    internal void Approve(ProtocolAddress address) => identities[address.Name].Approved = true;

    /// <inheritdoc/>
    public Task<IdentityKeyPair> GetIdentityKeyPairAsync() => Task.FromResult(keyPair);

    /// <inheritdoc/>
    public Task<uint> GetLocalRegistrationIdAsync() => Task.FromResult(113u);

    /// <inheritdoc/>
    public Task<IdentityKey?> GetIdentityAsync(ProtocolAddress address) =>
        Task.FromResult(identities.GetValueOrDefault(address.Name)?.Key);

    /// <inheritdoc/>
    public Task<bool> IsTrustedIdentityAsync(ProtocolAddress address, IdentityKey identity, IdentityDirection direction)
    {
        if (address.Name == localAddress.Name)
            return Task.FromResult(identity == keyPair.IdentityKey);
        if (direction == IdentityDirection.Receiving || !identities.TryGetValue(address.Name, out var stored))
            return Task.FromResult(true);
        if (stored.Key != identity && behavior == "iOS")
            return Task.FromException<bool>(new SignalProtocolException(SignalProtocolError.ApplicationCallbackError,
                "identityKeyMismatchForOutgoingMessage"));
        return Task.FromResult(stored.Key == identity && stored.Approved);
    }

    /// <inheritdoc/>
    public async Task<IdentityChange> SaveIdentityAsync(ProtocolAddress address, IdentityKey identity)
    {
        SaveCalls++;
        if (!identities.TryGetValue(address.Name, out var stored))
        {
            identities.Add(address.Name, new StoredIdentity(identity, approved: true));
            return IdentityChange.NewOrUnchanged;
        }
        if (stored.Key == identity)
        {
            await RecordReceivedIdentityAsync(address, identity);
            return IdentityChange.NewOrUnchanged;
        }

        identities[address.Name] = new StoredIdentity(identity, approved: false);
        SafetyNumberChanges++;
        foreach (var target in sessions.Addresses)
        {
            if (target.Name == address.Name && (behavior == "iOS" || target.DeviceId != address.DeviceId))
            {
                var record = (await sessions.LoadSessionAsync(target))!;
                record.ArchiveCurrentState();
                await sessions.StoreSessionAsync(target, record);
            }
        }
        return IdentityChange.ReplacedExisting;
    }

    /// <inheritdoc/>
    public Task RecordReceivedIdentityAsync(ProtocolAddress address, IdentityKey identity)
    {
        if (identities.TryGetValue(address.Name, out var stored) && stored.LastReceived != identity)
        {
            stored.LastReceived = identity;
            SafetyNumberChanges++;
        }
        return Task.CompletedTask;
    }

    private sealed class StoredIdentity(IdentityKey key, bool approved)
    {
        internal IdentityKey Key { get; } = key;
        internal bool Approved { get; set; } = approved;
        internal IdentityKey LastReceived { get; set; } = key;
    }
}
