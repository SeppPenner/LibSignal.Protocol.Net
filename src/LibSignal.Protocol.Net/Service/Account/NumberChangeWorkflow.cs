// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/components/settings/app/changenumber/ChangeNumberRepository.kt,
// migrations/FixChangeNumberErrorMigrationJob.kt and messages/SyncMessageProcessor.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.Keys;
using LibSignal.Service.Proto;
using LibSignal.Service.Registration;

namespace LibSignal.Service.Account;

/// <summary>Private local state saved before submitting a number change.</summary>
/// <param name="Account">The local ACI.</param>
/// <param name="PreviousPni">The previous phone-number identifier.</param>
/// <param name="PreviousNumber">The previous phone number.</param>
/// <param name="NewNumber">The requested phone number.</param>
/// <param name="LocalIdentity">The private identity and prekeys registered by this attempt.</param>
public sealed record PendingNumberChange(Aci Account, Pni PreviousPni, E164 PreviousNumber, E164 NewNumber,
    PreparedDeviceIdentity LocalIdentity)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PendingNumberChange);
}

/// <summary>Authenticated local device state for an applied number change.</summary>
/// <param name="Account">The account's ACI.</param>
/// <param name="Pni">The new phone-number identifier.</param>
/// <param name="Number">The new phone number.</param>
/// <param name="Identity">The private PNI identity key pair.</param>
/// <param name="RegistrationId">The local PNI protocol registration identifier.</param>
/// <param name="SignedPreKey">The registered signed EC prekey.</param>
/// <param name="LastResortPreKey">The registered last-resort prekey, when supplied.</param>
/// <param name="SyncTimestamp">The authenticated delivery timestamp for replay checks on a linked device.</param>
public sealed record ConfirmedNumberChange(Aci Account, Pni Pni, E164 Number, IdentityKeyPair Identity,
    uint RegistrationId, SignedPreKeyRecord SignedPreKey, KyberPreKeyRecord? LastResortPreKey, ulong? SyncTimestamp = null)
{
    /// <summary>Installs the registered private keys in the replacement PNI store.</summary>
    public async Task InstallAsync(ISignalServiceAccountDataStore pniStore)
    {
        if ((await pniStore.GetIdentityKeyPairAsync().ConfigureAwait(false)).IdentityKey != Identity.IdentityKey ||
            await pniStore.GetLocalRegistrationIdAsync().ConfigureAwait(false) != RegistrationId)
            throw new ArgumentException("The destination store must belong to this phone-number identity.", nameof(pniStore));
        await pniStore.SaveSignedPreKeyAsync(SignedPreKey.Id, SignedPreKey).ConfigureAwait(false);
        if (LastResortPreKey is { } last)
            await pniStore.SaveLastResortKyberPreKeyAsync(last.Id, last).ConfigureAwait(false);
    }

    /// <summary>Creates replacement PNI storage and reuses the current account identity store.</summary>
    public async Task<InMemorySignalServiceDataStore> CreateInMemoryStoresAsync(ISignalServiceDataStore previous)
    {
        if (previous.Aci != Account)
            throw new ArgumentException("The existing stores must belong to the same account.", nameof(previous));
        var pniStore = new InMemorySignalServiceAccountDataStore(Identity, RegistrationId) { IsMultiDevice = previous.IsMultiDevice };
        await InstallAsync(pniStore).ConfigureAwait(false);
        return new(Account, previous.AciStore, Pni, pniStore);
    }

    /// <summary>Creates the confirmed prekey metadata for the replacement PNI.</summary>
    public PreKeyRefreshState CreateRegisteredPreKeyState() => new(PreKeyRefreshService.RandomKeyId(),
        PreKeyRefreshService.Advance(SignedPreKey.Id, 1),
        LastResortPreKey is { } last ? PreKeyRefreshService.Advance(last.Id, 1) : PreKeyRefreshService.RandomKeyId(),
        SignedPreKey.Id, LastResortPreKey?.Id, SignedPreKey.Timestamp.ToDateTimeOffset(),
        LastResortPreKey?.Timestamp.ToDateTimeOffset());

    /// <inheritdoc/>
    public override string ToString() => nameof(ConfirmedNumberChange);
}

/// <summary>Persists in-progress number changes and commits the replacement phone number and identity.</summary>
public interface INumberChangeStore
{
    /// <summary>Reads any attempt saved before the service request.</summary>
    Task<PendingNumberChange?> LoadPendingAsync(CancellationToken cancellationToken);

    /// <summary>Saves the attempt before sending it, or clears an attempt confirmed as unapplied.</summary>
    Task SavePendingAsync(PendingNumberChange? pending, CancellationToken cancellationToken);

    /// <summary>Installs the confirmed number, identity and prekey metadata atomically with clearing the attempt.</summary>
    /// <remarks>Persist the sync timestamp and request PNI rotation when applying a linked-device update.</remarks>
    Task CommitAsync(ConfirmedNumberChange change, CancellationToken cancellationToken);
}

internal sealed class NumberChangeWorkflow(INumberChangeStore storage,
    Func<CancellationToken, Task<WhoAmIResponse>> whoAmI,
    Func<Pni, CancellationToken, Task<IdentityKey>> getIdentity)
{
    private const int Attempts = 5;
    private static readonly ConditionalWeakTable<INumberChangeStore, SignalSessionLock> Locks = new();

    internal async Task<ConfirmedNumberChange> ChangeAsync(Aci aci, Pni previousPni, E164 previousNumber, E164 number,
        Func<CancellationToken, Task<PreparedNumberChange>> prepare,
        Func<ChangePhoneNumberRequest, CancellationToken, Task<VerifyAccountResponse>> send,
        Func<AccountStatusException, CancellationToken, Task> repair, CancellationToken token)
    {
        using var lease = await Locks.GetValue(storage, _ => new SignalSessionLock()).AcquireAsync(token).ConfigureAwait(false);
        if (await storage.LoadPendingAsync(token).ConfigureAwait(false) is not null)
            throw new InvalidOperationException("Reconcile the pending number change before starting another one.");

        for (int attempt = 1; ; attempt++)
        {
            var prepared = await prepare(token).ConfigureAwait(false);
            var pending = new PendingNumberChange(aci, previousPni, previousNumber, number, prepared.LocalIdentity);
            await storage.SavePendingAsync(pending, token).ConfigureAwait(false);
            ConfirmedNumberChange change;
            try
            {
                var response = await send(prepared.Request, token).ConfigureAwait(false);
                change = Confirm(pending, response.Aci, response.Pni, response.Number);
            }
            catch (AccountStatusException error) when (attempt < Attempts &&
                (error.MismatchedDevices is not null || error.StaleDevices is not null))
            {
                await repair(error, token).ConfigureAwait(false);
                continue;
            }
            catch (Exception error) when (IsRequestFailure(error))
            {
                bool rejected = error is ServiceStatusException { StatusCode: >= 400 and < 500 and not 408 };
                var reconciled = await ReconcileCoreAsync(pending, rejected, token).ConfigureAwait(false);
                if (reconciled is null)
                    throw;
                return reconciled;
            }

            await storage.CommitAsync(change, token).ConfigureAwait(false);
            return change;
        }
    }

    internal async Task<ConfirmedNumberChange?> ReconcileAsync(CancellationToken token)
    {
        using var lease = await Locks.GetValue(storage, _ => new SignalSessionLock()).AcquireAsync(token).ConfigureAwait(false);
        var pending = await storage.LoadPendingAsync(token).ConfigureAwait(false);
        return pending is null ? null : await ReconcileCoreAsync(pending, true, token).ConfigureAwait(false);
    }

    private async Task<ConfirmedNumberChange?> ReconcileCoreAsync(PendingNumberChange pending, bool clearIfUnapplied,
        CancellationToken token)
    {
        var reported = await whoAmI(token).ConfigureAwait(false);
        if (reported.Aci == pending.Account.Uuid && reported.Pni == pending.PreviousPni.Uuid &&
            reported.Number == pending.PreviousNumber.ToString())
        {
            if (clearIfUnapplied)
                await storage.SavePendingAsync(null, token).ConfigureAwait(false);
            return null;
        }

        var confirmed = Confirm(pending, reported.Aci, reported.Pni, reported.Number);
        if (await getIdentity(confirmed.Pni, token).ConfigureAwait(false) != pending.LocalIdentity.Identity.IdentityKey)
            throw new MalformedServiceResponseException("The reported PNI identity does not match the saved number change.");

        await storage.CommitAsync(confirmed, token).ConfigureAwait(false);
        return confirmed;
    }

    private static ConfirmedNumberChange Confirm(PendingNumberChange pending, Guid? aci, Guid? pni, string? number)
    {
        if (aci != pending.Account.Uuid || pni is not { } id || id == Guid.Empty || id == pending.PreviousPni.Uuid ||
            number != pending.NewNumber.ToString())
            throw new MalformedServiceResponseException("The service did not confirm the requested number and replacement PNI.");
        var identity = pending.LocalIdentity;
        return new(pending.Account, new Pni(id), pending.NewNumber, identity.Identity, identity.RegistrationId,
            identity.SignedPreKey, identity.LastResortPreKey);
    }

    private static bool IsRequestFailure(Exception error) => error is IOException or HttpRequestException or TimeoutException;
}

/// <summary>Reads authenticated PNI changes sent by the primary to a linked device.</summary>
public static class LinkedNumberChange
{
    /// <summary>Decodes a fresh number-change sync for this account, returning null for unrelated messages and replays.</summary>
    public static ConfirmedNumberChange? Read(ReceivedServiceMessage.Success received, Aci localAccount, DeviceId localDevice,
        ulong lastSyncTimestamp = 0)
    {
        if (localDevice.Value <= 1 || received.Content.SyncMessage?.PniChangeNumber is not { } update)
            return null;
        var metadata = received.Metadata.EnvelopeMetadata;
        if (metadata.SourceDeviceId.Value != 1 || metadata.SourceServiceId != localAccount.ToServiceId() ||
            metadata.DestinationServiceId != localAccount.ToServiceId() || received.Metadata.ServerReceivedTimestamp <= lastSyncTimestamp)
            return null;

        var envelope = Envelope.Parser.ParseFrom(received.Message.Envelope.Span);
        var pni = envelope.HasUpdatedPniBinary
            ? envelope.UpdatedPniBinary.Length == 16 ? ServiceIdentifiers.ParsePni(null, envelope.UpdatedPniBinary.Span) : null
            : ServiceIdentifiers.ParsePni(envelope.UpdatedPni);
        if (pni is not { } phone || phone.Uuid == Guid.Empty || update.RegistrationId is 0 or > 16_383 ||
            update.IdentityKeyPair.IsEmpty || update.SignedPreKey.IsEmpty || update.NewE164.Length is < 2 or > 16 ||
            update.NewE164[0] != '+' || update.NewE164[1] is < '1' or > '9' ||
            update.NewE164.AsSpan(1).ContainsAnyExceptInRange('0', '9'))
            throw new InvalidDataException("Invalid phone-number synchronization update.");

        var identity = IdentityKeyPair.Deserialize(update.IdentityKeyPair.Span);
        var signed = SignedPreKeyRecord.Deserialize(update.SignedPreKey.Span);
        var ec = signed.KeyPair;
        if (!identity.PrivateKey.GetPublicKey().Equals(identity.PublicKey) || !ec.PrivateKey.GetPublicKey().Equals(ec.PublicKey) ||
            !identity.PublicKey.VerifySignature(ec.PublicKey.Serialize(), signed.Signature.Span))
            throw new InvalidDataException("Invalid signed EC key in the phone-number update.");

        KyberPreKeyRecord? last = null;
        if (update.HasLastResortKyberPreKey)
        {
            last = KyberPreKeyRecord.Deserialize(update.LastResortKyberPreKey.Span);
            var kem = last.KeyPair;
            if (!identity.PublicKey.VerifySignature(kem.PublicKey.Serialize(), last.Signature.Span))
                throw new InvalidDataException("Invalid signed KEM key in the phone-number update.");
        }

        return new(localAccount, phone, E164.Parse(update.NewE164), identity, update.RegistrationId, signed, last,
            received.Metadata.ServerReceivedTimestamp);
    }
}
