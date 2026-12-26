// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/jobs/PreKeysSyncJob.kt,
// app/src/main/java/org/thoughtcrime/securesms/crypto/PreKeyUtil.java and
// app/src/main/java/org/thoughtcrime/securesms/crypto/storage/PreKeyMetadataStore.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;

namespace LibSignal.Service.Keys;

/// <summary>Persistent prekey generation counters and the confirmed repeated-use key state for one local identity.</summary>
/// <param name="NextOneTimeEc">The next one-time EC key ID.</param>
/// <param name="NextSignedEc">The next signed EC key ID.</param>
/// <param name="NextKyber">The next one-time or repeated-use KEM key ID.</param>
/// <param name="ActiveSignedEc">The most recently confirmed signed EC key ID.</param>
/// <param name="ActiveLastResort">The most recently confirmed last-resort KEM key ID.</param>
/// <param name="SignedRotation">The last successful signed EC rotation.</param>
/// <param name="LastResortRotation">The last successful last-resort KEM rotation.</param>
/// <param name="LastForcedRotation">The last successful forced refresh.</param>
/// <param name="LastFullRefresh">The last successful refresh of all local identities, stored on the ACI.</param>
/// <param name="PendingPniRotation">Whether a number change requires forced PNI rotation, stored on the ACI.</param>
public sealed record PreKeyRefreshState(uint NextOneTimeEc, uint NextSignedEc, uint NextKyber,
    uint? ActiveSignedEc = null, uint? ActiveLastResort = null, DateTimeOffset? SignedRotation = null,
    DateTimeOffset? LastResortRotation = null, DateTimeOffset? LastForcedRotation = null,
    DateTimeOffset? LastFullRefresh = null, bool PendingPniRotation = false)
{
    /// <summary>Creates random starting IDs for a freshly generated local identity.</summary>
    public static PreKeyRefreshState Create() => new(PreKeyRefreshService.RandomKeyId(),
        PreKeyRefreshService.RandomKeyId(), PreKeyRefreshService.RandomKeyId());
}

/// <summary>Stores prekey upload metadata separately from the receiver's protocol keys.</summary>
public interface IPreKeyRefreshStateStore
{
    /// <summary>Loads the key counters and confirmed server state, if initialized.</summary>
    Task<PreKeyRefreshState?> LoadAsync(ServiceId id);

    /// <summary>Persists one identity's state as a single replacement.</summary>
    Task SaveAsync(ServiceId id, PreKeyRefreshState state);
}

/// <summary>An in-memory store for key counters and confirmed upload metadata.</summary>
public sealed class InMemoryPreKeyRefreshStateStore : IPreKeyRefreshStateStore
{
    private readonly ConcurrentDictionary<ServiceId, PreKeyRefreshState> states = new();

    /// <inheritdoc/>
    public Task<PreKeyRefreshState?> LoadAsync(ServiceId id) => Task.FromResult(states.GetValueOrDefault(id));

    /// <inheritdoc/>
    public Task SaveAsync(ServiceId id, PreKeyRefreshState state)
    {
        states[id] = state;
        return Task.CompletedTask;
    }
}

/// <summary>Generates, uploads, rotates and prunes the account's prekeys.</summary>
public sealed class PreKeyRefreshService(IServicePreKeyUpload upload, IPreKeyRefreshStateStore state,
    TimeProvider? timeProvider = null, TimeSpan? forceRefreshInterval = null)
{
    private const int KeyIdLimit = 0xff_ffff;
    private const int BatchSize = 100;
    private const int MinimumAvailable = 10;
    private static readonly TimeSpan RotationInterval = TimeSpan.FromDays(2);
    private static readonly TimeSpan MaximumKeyAge = TimeSpan.FromDays(14);
    private static readonly ConditionalWeakTable<ISignalServiceAccountDataStore, SignalSessionLock> RefreshLocks = new();
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Refreshes the ACI and optional PNI keys with the Android prekey policy.</summary>
    public async Task RefreshAsync(ISignalServiceDataStore stores, bool force = false, bool forcePni = false,
        CancellationToken cancellationToken = default)
    {
        using var lease = await RefreshLocks.GetValue(stores.AciStore, _ => new SignalSessionLock())
            .AcquireAsync(cancellationToken).ConfigureAwait(false);
        var aci = stores.Aci.ToServiceId();
        var aciState = await LoadStateAsync(aci).ConfigureAwait(false);
        var phone = stores.Pni?.ToServiceId();
        var phoneStore = stores.PniStore;
        var pniState = phone is { } pniId ? await LoadStateAsync(pniId).ConfigureAwait(false) : null;
        if (forcePni && !aciState.PendingPniRotation)
        {
            aciState = aciState with { PendingPniRotation = true };
            await state.SaveAsync(aci, aciState).ConfigureAwait(false);
        }

        var now = clock.GetUtcNow();
        bool rotate = force && (!await IsConsistentAsync(aci, stores.AciStore, aciState, cancellationToken).ConfigureAwait(false) ||
            phone is { } id && phoneStore is not null &&
            !await IsConsistentAsync(id, phoneStore, pniState!, cancellationToken).ConfigureAwait(false) ||
            aciState.LastForcedRotation is not { } lastForce || lastForce > now ||
            now - lastForce > (forceRefreshInterval ?? TimeSpan.FromHours(1)));
        var (aciCounts, pniCounts) = await upload.GetAccountPreKeyCountsAsync(phone is not null, cancellationToken).ConfigureAwait(false);
        aciState = await RefreshIdentityAsync(aci, stores.AciStore, aciState, aciCounts, rotate, cancellationToken).ConfigureAwait(false);
        bool rotatePni = rotate || aciState.PendingPniRotation;
        if (phone is { } pni && phoneStore is not null)
            await RefreshIdentityAsync(pni, phoneStore, pniState!, pniCounts!, rotatePni, cancellationToken).ConfigureAwait(false);

        var completed = clock.GetUtcNow();
        await state.SaveAsync(aci, aciState with
        {
            LastFullRefresh = completed,
            LastForcedRotation = rotate || rotatePni && phone is not null ? completed : aciState.LastForcedRotation,
            PendingPniRotation = phone is null && aciState.PendingPniRotation
        }).ConfigureAwait(false);
    }

    /// <summary>Determines whether an application should schedule regular prekey maintenance.</summary>
    public async Task<bool> IsRefreshDueAsync(ISignalServiceDataStore stores)
    {
        var aci = await state.LoadAsync(stores.Aci.ToServiceId()).ConfigureAwait(false);
        if (aci?.ActiveSignedEc is null || aci.ActiveLastResort is null || aci.PendingPniRotation ||
            IsDue(aci.LastFullRefresh, clock.GetUtcNow(), RotationInterval))
            return true;
        if (stores.Pni is not { } pni)
            return false;
        var phone = await state.LoadAsync(pni.ToServiceId()).ConfigureAwait(false);
        return phone?.ActiveSignedEc is null || phone.ActiveLastResort is null;
    }

    /// <summary>Checks whether the confirmed repeated-use keys require refresh before sending.</summary>
    public async Task<bool> IsRotationRequiredBeforeSendingAsync(ServiceId id)
    {
        var saved = await state.LoadAsync(id).ConfigureAwait(false);
        DateTimeOffset now = clock.GetUtcNow();
        return saved?.ActiveSignedEc is null || saved.ActiveLastResort is null ||
            IsDue(saved.SignedRotation, now, MaximumKeyAge) || IsDue(saved.LastResortRotation, now, MaximumKeyAge);
    }

    internal static uint RandomKeyId() => (uint)RandomNumberGenerator.GetInt32(KeyIdLimit);

    internal static SignedPreKeyRecord GenerateSigned(uint id, Timestamp now, PrivateKey identity)
    {
        var key = KeyPair.Generate();
        return new(id, now, key, identity.CalculateSignature(key.PublicKey.Serialize()));
    }

    internal static KyberPreKeyRecord GenerateKyber(uint id, Timestamp now, PrivateKey identity)
    {
        var key = KemKeyPair.Generate(KemKeyType.Kyber1024);
        return new(id, now, key, identity.CalculateSignature(key.PublicKey.Serialize()));
    }

    internal static uint Advance(uint start, int count) => (uint)(((ulong)start + (uint)count) % KeyIdLimit);

    private async Task<PreKeyRefreshState> LoadStateAsync(ServiceId id) =>
        await state.LoadAsync(id).ConfigureAwait(false) ?? PreKeyRefreshState.Create();

    private async Task<PreKeyRefreshState> RefreshIdentityAsync(ServiceId id, ISignalServiceAccountDataStore store,
        PreKeyRefreshState saved, PreKeyCounts counts, bool rotate, CancellationToken token)
    {
        var identity = await store.GetIdentityKeyPairAsync().ConfigureAwait(false);
        var now = clock.GetUtcNow();
        bool rotateSigned = rotate || saved.ActiveSignedEc is null || IsDue(saved.SignedRotation, now, RotationInterval);
        bool rotateLastResort = rotate || saved.ActiveLastResort is null || IsDue(saved.LastResortRotation, now, RotationInterval);
        bool addEc = rotate || counts.Count < MinimumAvailable;
        bool addKyber = rotate || counts.PqCount < MinimumAvailable;
        if (rotateSigned || rotateLastResort || addEc || addKyber)
        {
            var reserved = saved with
            {
                NextOneTimeEc = Advance(saved.NextOneTimeEc, addEc ? BatchSize : 0),
                NextSignedEc = Advance(saved.NextSignedEc, rotateSigned ? 1 : 0),
                NextKyber = Advance(saved.NextKyber, (rotateLastResort ? 1 : 0) + (addKyber ? BatchSize : 0))
            };
            await state.SaveAsync(id, reserved).ConfigureAwait(false);
            Timestamp stamp = Timestamp.FromDateTimeOffset(now);
            var signed = rotateSigned ? GenerateSigned(saved.NextSignedEc, stamp, identity.PrivateKey) : null;
            var last = rotateLastResort ? GenerateKyber(saved.NextKyber, stamp, identity.PrivateKey) : null;
            var ec = addEc ? Enumerable.Range(0, BatchSize).Select(i => new PreKeyRecord(Advance(saved.NextOneTimeEc, i), KeyPair.Generate())).ToArray() : null;
            var pq = addKyber ? Enumerable.Range(0, BatchSize).Select(i => GenerateKyber(
                Advance(saved.NextKyber, i + (rotateLastResort ? 1 : 0)), stamp, identity.PrivateKey)).ToArray() : null;

            if (signed is not null)
                await store.SaveSignedPreKeyAsync(signed.Id, signed).ConfigureAwait(false);
            if (last is not null)
                await store.SaveLastResortKyberPreKeyAsync(last.Id, last).ConfigureAwait(false);
            if (ec is not null)
            {
                await store.MarkOneTimeEcPreKeysStaleAsync(now).ConfigureAwait(false);
                foreach (var key in ec)
                    await store.SavePreKeyAsync(key.Id, key).ConfigureAwait(false);
            }
            if (pq is not null)
            {
                await store.MarkOneTimeKyberPreKeysStaleAsync(now).ConfigureAwait(false);
                foreach (var key in pq)
                    await store.SaveKyberPreKeyAsync(key.Id, key).ConfigureAwait(false);
            }

            saved = reserved;
            if (ec is not null)
                await upload.SetPreKeysAsync(new PreKeyUpload(id.Kind, OneTimeEcPreKeys: ec), token).ConfigureAwait(false);
            if (pq is not null)
                await upload.SetPreKeysAsync(new PreKeyUpload(id.Kind, OneTimeKyberPreKeys: pq), token).ConfigureAwait(false);
            if (signed is not null)
            {
                await upload.SetPreKeysAsync(new PreKeyUpload(id.Kind, SignedPreKey: signed), token).ConfigureAwait(false);
                saved = saved with { ActiveSignedEc = signed.Id, SignedRotation = clock.GetUtcNow() };
                await state.SaveAsync(id, saved).ConfigureAwait(false);
            }
            if (last is not null)
            {
                await upload.SetPreKeysAsync(new PreKeyUpload(id.Kind, LastResortKyberPreKey: last), token).ConfigureAwait(false);
                saved = saved with { ActiveLastResort = last.Id, LastResortRotation = clock.GetUtcNow() };
                await state.SaveAsync(id, saved).ConfigureAwait(false);
            }
        }

        var cutoff = Timestamp.FromDateTimeOffset(now.AddDays(-30));
        foreach (var key in (await store.LoadSignedPreKeysAsync().ConfigureAwait(false))
            .Where(key => key.Id != saved.ActiveSignedEc && key.Timestamp.CompareTo(cutoff) < 0)
            .OrderByDescending(key => key.Timestamp).Skip(1))
            await store.RemoveSignedPreKeyAsync(key.Id).ConfigureAwait(false);
        foreach (var key in (await store.LoadLastResortKyberPreKeysAsync().ConfigureAwait(false))
            .Where(key => key.Id != saved.ActiveLastResort && key.Timestamp.CompareTo(cutoff) < 0)
            .OrderByDescending(key => key.Timestamp).Skip(1))
            await store.RemoveKyberPreKeyAsync(key.Id).ConfigureAwait(false);
        await store.DeleteStaleOneTimeEcPreKeysAsync(now.AddDays(-90), 200).ConfigureAwait(false);
        await store.DeleteStaleOneTimeKyberPreKeysAsync(now.AddDays(-90), 200).ConfigureAwait(false);
        return saved;
    }

    private async Task<bool> IsConsistentAsync(ServiceId id, ISignalServiceAccountDataStore store,
        PreKeyRefreshState saved, CancellationToken token)
    {
        if (saved.ActiveSignedEc is not { } signed || saved.ActiveLastResort is not { } last)
            return false;
        try
        {
            await upload.CheckRepeatedUseKeysConsistencyAsync(id.Kind, (await store.GetIdentityKeyPairAsync().ConfigureAwait(false)).IdentityKey,
                await store.GetSignedPreKeyAsync(signed).ConfigureAwait(false),
                await store.GetKyberPreKeyAsync(last).ConfigureAwait(false), token).ConfigureAwait(false);
            return true;
        }
        catch (ServiceStatusException error) when (error.StatusCode is >= 400 and < 500 and not 429)
        {
            return false;
        }
        catch (SignalProtocolException error) when (error.Error is SignalProtocolError.InvalidSignedPreKeyId or SignalProtocolError.InvalidKyberPreKeyId)
        {
            return false;
        }
    }

    private static bool IsDue(DateTimeOffset? previous, DateTimeOffset now, TimeSpan interval) =>
        previous is null || previous > now || now - previous >= interval;
}
