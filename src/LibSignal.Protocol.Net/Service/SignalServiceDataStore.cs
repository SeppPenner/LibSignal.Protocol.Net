// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceDataStore.java,
// SignalServiceAccountDataStore.java, SignalServiceSessionStore.java, SignalServiceSenderKeyStore.java,
// SignalServicePreKeyStore.kt, SignalServiceKyberPreKeyStore.kt and SignalSessionLock.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;

namespace LibSignal.Service;

/// <summary>Provides key rotation operations for one-time Curve25519 prekeys.</summary>
public interface ISignalServicePreKeyStore : IPreKeyStore
{
    /// <summary>Marks all currently unmarked one-time prekeys as superseded at the given time.</summary>
    Task MarkOneTimeEcPreKeysStaleAsync(DateTimeOffset staleSince);

    /// <summary>Prunes superseded one-time prekeys, retaining at least the specified number of one-time keys.</summary>
    Task DeleteStaleOneTimeEcPreKeysAsync(DateTimeOffset threshold, int minimumCount);
}

/// <summary>Provides enumeration and archival cleanup of signed Curve25519 prekeys.</summary>
public interface ISignalServiceSignedPreKeyStore : ISignedPreKeyStore
{
    /// <summary>Returns the signed prekeys currently stored for the account identity.</summary>
    Task<IReadOnlyList<SignedPreKeyRecord>> LoadSignedPreKeysAsync();

    /// <summary>Removes a retired signed prekey.</summary>
    Task RemoveSignedPreKeyAsync(uint id);
}

/// <summary>Provides rotation and replay tracking for post-quantum prekeys.</summary>
public interface ISignalServiceKyberPreKeyStore : IKyberPreKeyStore
{
    /// <summary>Saves a reusable last-resort prekey.</summary>
    Task SaveLastResortKyberPreKeyAsync(uint id, KyberPreKeyRecord record);

    /// <summary>Loads the retained last-resort prekeys.</summary>
    Task<IReadOnlyList<KyberPreKeyRecord>> LoadLastResortKyberPreKeysAsync();

    /// <summary>Removes a prekey and any replay state associated with it.</summary>
    Task RemoveKyberPreKeyAsync(uint id);

    /// <summary>Marks all currently unmarked one-time prekeys as superseded at the given time.</summary>
    Task MarkOneTimeKyberPreKeysStaleAsync(DateTimeOffset staleSince);

    /// <summary>Prunes superseded one-time prekeys, retaining at least the specified number of one-time keys.</summary>
    Task DeleteStaleOneTimeKyberPreKeysAsync(DateTimeOffset threshold, int minimumCount);
}

/// <summary>Provides session lookup and archival for fan-out and device reconciliation.</summary>
public interface ISignalServiceSessionStore : ISessionStore
{
    /// <summary>Archives the active session for the address, if any.</summary>
    Task ArchiveSessionAsync(ProtocolAddress address);

    /// <summary>Loads detached snapshots of all active sessions for the requested service IDs.</summary>
    Task<IReadOnlyDictionary<ProtocolAddress, SessionRecord>> LoadActiveSessionsAsync(
        IReadOnlyCollection<ServiceId> recipients, DateTimeOffset now);
}

/// <summary>Tracks delivery of sender-key distributions to individual devices.</summary>
public interface ISignalServiceSenderKeyStore : ISenderKeyStore
{
    /// <summary>Gets the device addresses that have received the distribution.</summary>
    Task<IReadOnlySet<ProtocolAddress>> GetSenderKeySharedWithAsync(Guid distributionId);

    /// <summary>Records successful delivery of the distribution to the given devices.</summary>
    Task MarkSenderKeySharedWithAsync(Guid distributionId, IReadOnlyCollection<ProtocolAddress> addresses);

    /// <summary>Clears distribution history for the given devices after a session reset.</summary>
    Task ClearSenderKeySharedWithAsync(IReadOnlyCollection<ProtocolAddress> addresses);
}

/// <summary>A local identity's persistent protocol and service store.</summary>
public interface ISignalServiceAccountDataStore : IProtocolStore, ISignalServiceSessionStore,
    ISignalServiceSenderKeyStore, ISignalServicePreKeyStore, ISignalServiceSignedPreKeyStore, ISignalServiceKyberPreKeyStore
{
    /// <summary>Gets or sets whether this account has linked devices.</summary>
    bool IsMultiDevice { get; set; }
}

/// <summary>Resolves the separate protocol accounts for the local ACI and optional PNI.</summary>
public interface ISignalServiceDataStore
{
    /// <summary>The local account identifier.</summary>
    Aci Aci { get; }

    /// <summary>The local phone number identifier, if registered.</summary>
    Pni? Pni { get; }

    /// <summary>The protocol store associated with the local account identifier.</summary>
    ISignalServiceAccountDataStore AciStore { get; }

    /// <summary>The separate protocol store for the local phone number identifier, if registered.</summary>
    ISignalServiceAccountDataStore? PniStore { get; }

    /// <summary>Gets the store for a matching local identifier.</summary>
    ISignalServiceAccountDataStore Get(ServiceId account);

    /// <summary>Whether this account has linked devices.</summary>
    bool IsMultiDevice => AciStore.IsMultiDevice;
}

/// <summary>Serializes stateful Signal session and group operations.</summary>
public interface ISignalSessionLock
{
    /// <summary>Acquires a lease that releases the lock on disposal.</summary>
    ValueTask<IDisposable> AcquireAsync(CancellationToken cancellationToken = default);
}

/// <summary>An asynchronous session lock that can be shared by service operations.</summary>
public sealed class SignalSessionLock : ISignalSessionLock
{
    private static readonly ConditionalWeakTable<IProtocolStore, SignalSessionLock> Locks = new();
    private readonly SemaphoreSlim mutex = new(1);

    /// <summary>Gets the default lock shared by all service components using the same store instance.</summary>
    public static SignalSessionLock ForStore(IProtocolStore store) => Locks.GetValue(store, _ => new SignalSessionLock());

    /// <inheritdoc/>
    public async ValueTask<IDisposable> AcquireAsync(CancellationToken cancellationToken = default)
    {
        await mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Lease(mutex);
    }

    private sealed class Lease(SemaphoreSlim semaphore) : IDisposable
    {
        private SemaphoreSlim? current = semaphore;

        public void Dispose() => Interlocked.Exchange(ref current, null)?.Release();
    }
}
