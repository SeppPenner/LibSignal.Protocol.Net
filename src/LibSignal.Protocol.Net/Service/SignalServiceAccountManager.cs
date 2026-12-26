// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceAccountManager.java,
// app/src/main/java/org/thoughtcrime/securesms/profiles/manage/UsernameRepository.kt and
// app/src/main/java/org/thoughtcrime/securesms/components/settings/app/changenumber/ChangeNumberRepository.kt and
// app/src/main/java/org/thoughtcrime/securesms/jobs/AccountConsistencyWorkerJob.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Attest;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Provisioning;
using LibSignal.Service.Account;
using LibSignal.Service.Cds;
using LibSignal.Service.Crypto;
using LibSignal.Service.Keys;
using LibSignal.Service.Link;
using LibSignal.Service.Messages;
using LibSignal.Service.Profiles;
using LibSignal.Service.Proto;
using LibSignal.Service.Registration;
using LibSignal.Service.Svr;
using LibSignal.Usernames;
using LibSignal.ZkGroup;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service;

/// <summary>A username and the lookup handle and entropy for its encrypted link.</summary>
/// <param name="Username">The confirmed username.</param>
/// <param name="Handle">The opaque link handle assigned by the service.</param>
/// <param name="Entropy">The key material distributed with the link to its intended readers.</param>
public sealed record AccountUsernameLink(Username Username, Guid Handle, ByteString Entropy)
{
    /// <summary>Encodes the confirmed link as a shareable URL.</summary>
    public string ToUrl() => new UsernameLinkComponents(Handle, Entropy).ToUrl();

    /// <inheritdoc/>
    public override string ToString() => nameof(AccountUsernameLink);
}

/// <summary>A linked-device verification token and the optional hybrid provisioning secrets.</summary>
/// <param name="TokenIdentifier">The token used to wait for the linked device.</param>
/// <param name="EncryptedMessage">The hybrid exchange containing link-and-sync material when applicable.</param>
public sealed record PendingLinkedDevice(string TokenIdentifier, EncryptedProvisioningMessage? EncryptedMessage = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PendingLinkedDevice);
}

/// <summary>A prepared number change to retain across retries of the authenticated account request.</summary>
/// <param name="Request">The wire request containing per-device public keys and encrypted updates.</param>
/// <param name="LocalIdentity">The private key state to install when the new PNI is confirmed.</param>
public sealed record PreparedNumberChange(ChangePhoneNumberRequest Request, PreparedDeviceIdentity LocalIdentity)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(PreparedNumberChange);
}

/// <summary>A decrypted versioned profile with optional credential and avatar path.</summary>
/// <param name="Name">The decrypted name fields.</param>
/// <param name="About">The decrypted about text.</param>
/// <param name="AboutEmoji">The decrypted about emoji.</param>
/// <param name="PaymentAddress">The authenticated encoded payments address.</param>
/// <param name="SharePhoneNumber">The decrypted phone number sharing preference when present.</param>
/// <param name="Avatar">The CDN object key, when present.</param>
/// <param name="Credential">The locally verified profile key credential, when requested and supplied.</param>
public sealed record AccountProfile(string? Name, string? About, string? AboutEmoji, ByteString? PaymentAddress,
    bool? SharePhoneNumber, string? Avatar, ExpiringProfileKeyCredential? Credential)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(AccountProfile);
}

/// <summary>Orchestrates authenticated account functions using the existing service APIs.</summary>
public sealed class SignalServiceAccountManager(AccountApi account, LinkDeviceApi linkedDevices, ProfileService profiles,
    PreKeyRefreshService? preKeys = null, SecureValueRecoveryV2? svr = null, CdsiV2Service? cdsi = null,
    SignalWebSocket? authenticated = null, PushServiceSocket? rest = null, UsernameApi? usernames = null)
{
    /// <summary>Returns the authenticated account's identifiers and service entitlements.</summary>
    public Task<WhoAmIResponse> WhoAmIAsync(CancellationToken cancellationToken = default) =>
        account.WhoAmIAsync(cancellationToken);

    /// <summary>Checks connectivity to the storage service through the configured REST socket.</summary>
    public Task CheckNetworkConnectionAsync(CancellationToken cancellationToken = default) =>
        (rest ?? throw new InvalidOperationException("The REST socket is required.")).PingStorageAsync(cancellationToken);

    /// <summary>Cancels active requests on the configured REST socket.</summary>
    public void CancelInFlightRequests() => rest?.CancelInFlightRequests();

    /// <summary>Returns the first registered identity whose profile reports a different public identity key.</summary>
    public async Task<ServiceId?> FindInconsistentIdentityAsync(ISignalServiceDataStore stores,
        CancellationToken cancellationToken = default)
    {
        var aci = stores.Aci.ToServiceId();
        if (!await MatchesProfileIdentityAsync(aci, stores.AciStore, cancellationToken).ConfigureAwait(false))
            return aci;
        if (stores.Pni is { } phone && stores.PniStore is { } store &&
            !await MatchesProfileIdentityAsync(phone.ToServiceId(), store, cancellationToken).ConfigureAwait(false))
            return phone.ToServiceId();
        return null;
    }

    private async Task<bool> MatchesProfileIdentityAsync(ServiceId id, ISignalServiceAccountDataStore store, CancellationToken token)
    {
        var result = await profiles.GetProfileAsync(id, cancellationToken: token).ConfigureAwait(false);
        var local = await store.GetIdentityKeyPairAsync().ConfigureAwait(false);
        return result.Profile.IdentityKey == Convert.ToBase64String(local.IdentityKey.Serialize());
    }

    /// <summary>Updates the device attributes registered with the service.</summary>
    public Task SetAccountAttributesAsync(AccountAttributes attributes, CancellationToken cancellationToken = default) =>
        account.SetAccountAttributesAsync(attributes, cancellationToken);

    /// <summary>Refreshes and prunes the active account's stored ACI and PNI prekeys.</summary>
    public Task RefreshPreKeysAsync(ISignalServiceDataStore stores, bool force = false, bool forcePni = false,
        CancellationToken cancellationToken = default) =>
        (preKeys ?? throw new InvalidOperationException("The prekey maintenance service is required."))
        .RefreshAsync(stores, force, forcePni, cancellationToken);

    /// <summary>Requests a link code and provisions the secondary's legacy session.</summary>
    /// <remarks>Set the primary account store's linked-device flag after success, or use the store-aware overload.</remarks>
    public async Task<PendingLinkedDevice> AddDeviceAsync(string address, ReadOnlyMemory<byte> publicKey,
        ProvisioningAccount source, string? userAgent = null, CancellationToken cancellationToken = default)
    {
        var link = await linkedDevices.GetVerificationCodeAsync(cancellationToken).ConfigureAwait(false);
        await linkedDevices.ProvisionAsync(address, publicKey, source.ToMessage(link.VerificationCode, userAgent), cancellationToken)
            .ConfigureAwait(false);
        return new(link.TokenIdentifier);
    }

    /// <summary>Provisions a legacy link and records successful provisioning in the primary account store.</summary>
    public async Task<PendingLinkedDevice> AddDeviceAsync(ISignalServiceDataStore stores, string address,
        ReadOnlyMemory<byte> publicKey, ProvisioningAccount source, string? userAgent = null,
        CancellationToken cancellationToken = default)
    {
        ValidateLinkAccount(stores, source);
        var link = await AddDeviceAsync(address, publicKey, source, userAgent, cancellationToken).ConfigureAwait(false);
        stores.AciStore.IsMultiDevice = true;
        return link;
    }

    /// <summary>Requests a link code and provisions the secondary's post-quantum session.</summary>
    /// <remarks>Set the primary account store's linked-device flag after success, or use the store-aware overload.</remarks>
    public async Task<PendingLinkedDevice> AddDeviceAsync(ProvisioningQrCode qr, ProvisioningAccount source,
        string? userAgent = null, CancellationToken cancellationToken = default)
    {
        var link = await linkedDevices.GetVerificationCodeAsync(cancellationToken).ConfigureAwait(false);
        var exchange = await linkedDevices.ProvisionPostQuantumAsync(qr, source.ToMessage(link.VerificationCode, userAgent),
            cancellationToken).ConfigureAwait(false);
        return new(link.TokenIdentifier, exchange);
    }

    /// <summary>Provisions a post-quantum link and records successful provisioning in the primary account store.</summary>
    public async Task<PendingLinkedDevice> AddDeviceAsync(ISignalServiceDataStore stores, ProvisioningQrCode qr,
        ProvisioningAccount source, string? userAgent = null, CancellationToken cancellationToken = default)
    {
        ValidateLinkAccount(stores, source);
        var link = await AddDeviceAsync(qr, source, userAgent, cancellationToken).ConfigureAwait(false);
        stores.AciStore.IsMultiDevice = true;
        return link;
    }

    private static void ValidateLinkAccount(ISignalServiceDataStore stores, ProvisioningAccount source)
    {
        if (stores.Aci != source.Aci)
            throw new ArgumentException("The provisioning identity does not match the account store.", nameof(source));
    }

    /// <summary>Waits for the secondary to finish linking.</summary>
    public Task<WaitForLinkedDeviceResponse> WaitForLinkedDeviceAsync(PendingLinkedDevice link, int timeoutSeconds = 30,
        CancellationToken cancellationToken = default) =>
        linkedDevices.WaitForLinkedDeviceAsync(link.TokenIdentifier, timeoutSeconds, cancellationToken);

    /// <summary>Encrypts and sets the specified device's display name.</summary>
    public Task SetDeviceNameAsync(DeviceId device, string name, PublicKey identity, CancellationToken cancellationToken = default) =>
        linkedDevices.SetDeviceNameAsync(device, DeviceNameCipher.Encrypt(Encoding.UTF8.GetBytes(name), identity), cancellationToken);

    /// <summary>Reads linked-device metadata in creation order and decrypts it with the local ACI key.</summary>
    public async Task<IReadOnlyList<LinkedDeviceDetails>> GetLinkedDevicesAsync(PrivateKey identity,
        CancellationToken cancellationToken = default) =>
        (await linkedDevices.GetDevicesAsync(cancellationToken).ConfigureAwait(false)).Where(device => device.Id.Value != 1)
            .Select(device => LinkedDeviceDetails.Decode(device, identity)).OrderBy(device => device.CreatedAtMilliseconds).ToArray();

    /// <summary>Unlinks a device from the authenticated account.</summary>
    public Task RemoveLinkedDeviceAsync(DeviceId device, CancellationToken cancellationToken = default) =>
        linkedDevices.RemoveDeviceAsync(device, cancellationToken);

    /// <summary>Updates the device name and sends an authenticated refresh notification to linked devices.</summary>
    public async Task<SendMessageResult> SetAndSyncDeviceNameAsync(DeviceId device, string name, PublicKey identity,
        SignalServiceMessageSender sender, CancellationToken cancellationToken = default)
    {
        await SetDeviceNameAsync(device, name, identity, cancellationToken).ConfigureAwait(false);
        return await sender.SendDeviceNameChangeAsync(device, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Prepares a replacement PNI identity and device-specific keys and encrypted sync updates for a number change.</summary>
    public async Task<PreparedNumberChange> PrepareNumberChangeAsync(E164 number, DeviceId localDevice,
        SignalServiceMessageSender sender, string? verificationSession = null, string? recoveryPassword = null,
        string? registrationLock = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(verificationSession) == string.IsNullOrEmpty(recoveryPassword))
            throw new ArgumentException("Supply exactly one verification session or recovery password.");
        var identity = IdentityKeyPair.Generate();
        var local = PreparedDeviceIdentity.Generate(identity);
        var signed = new Dictionary<string, SignedPreKeyRecord>();
        var last = new Dictionary<string, KyberPreKeyRecord>();
        var registrations = new Dictionary<string, uint>();
        var messages = new List<ChatDeviceMessage>();
        var devices = await sender.GetNumberChangeDevicesAsync(localDevice, cancellationToken).ConfigureAwait(false);
        var usedRegistrations = new HashSet<uint> { local.RegistrationId };

        foreach (var device in devices)
        {
            string key = device.ToString();
            var prepared = device == localDevice ? local : PreparedDeviceIdentity.Generate(identity);
            if (device != localDevice)
            {
                uint registration = prepared.RegistrationId;
                while (!usedRegistrations.Add(registration))
                    registration = (uint)RandomNumberGenerator.GetInt32(1, 16_384);
                prepared = prepared with { RegistrationId = registration };
            }
            signed.Add(key, prepared.SignedPreKey);
            last.Add(key, prepared.LastResortPreKey);
            registrations.Add(key, prepared.RegistrationId);
            if (device != localDevice)
            {
                var initialization = new SyncMessage.Types.PniChangeNumber
                {
                    IdentityKeyPair = ByteString.CopyFrom(identity.Serialize()),
                    SignedPreKey = ByteString.CopyFrom(prepared.SignedPreKey.Serialize()),
                    LastResortKyberPreKey = ByteString.CopyFrom(prepared.LastResortPreKey.Serialize()),
                    RegistrationId = prepared.RegistrationId,
                    NewE164 = number.ToString()
                };
                messages.Add(await sender.EncryptPniInitializationAsync(device, initialization, cancellationToken).ConfigureAwait(false));
            }
        }

        return new(new ChangePhoneNumberRequest(number, identity.IdentityKey, messages, signed, last, registrations,
            verificationSession, recoveryPassword, registrationLock), local);
    }

    /// <summary>Submits the prepared number change and returns the service-confirmed identifiers.</summary>
    public Task<VerifyAccountResponse> ChangeNumberAsync(PreparedNumberChange prepared, CancellationToken cancellationToken = default) =>
        account.ChangeNumberAsync(prepared.Request, cancellationToken);

    /// <summary>Persists and submits a primary-device number change, repairs linked sessions and installs confirmed keys.</summary>
    public Task<ConfirmedNumberChange> ChangeNumberAsync(E164 number, E164 previousNumber, ISignalServiceDataStore stores,
        SignalServiceMessageSender sender, INumberChangeStore changes, string? verificationSession = null,
        string? recoveryPassword = null, string? registrationLock = null, CancellationToken cancellationToken = default)
    {
        if (!sender.IsPrimaryFor(stores.Aci) || stores.Pni is not { } previousPni)
            throw new ArgumentException("Number changes require the primary device's account and phone-number identities.", nameof(stores));
        if (number == previousNumber)
            throw new ArgumentException("The requested number must differ from the current number.", nameof(number));

        return new NumberChangeWorkflow(changes, account.WhoAmIAsync, GetPhoneIdentityAsync).ChangeAsync(
            stores.Aci, previousPni, previousNumber, number,
            token => PrepareNumberChangeAsync(number, new DeviceId(1), sender, verificationSession,
                recoveryPassword, registrationLock, token), account.ChangeNumberAsync, sender.RepairNumberChangeDevicesAsync,
            cancellationToken);
    }

    /// <summary>Reconciles a saved attempt after a restart or an ambiguous delivery outcome.</summary>
    public Task<ConfirmedNumberChange?> ReconcileNumberChangeAsync(INumberChangeStore changes,
        CancellationToken cancellationToken = default) =>
        new NumberChangeWorkflow(changes, account.WhoAmIAsync, GetPhoneIdentityAsync).ReconcileAsync(cancellationToken);

    private async Task<IdentityKey> GetPhoneIdentityAsync(Pni pni, CancellationToken token)
    {
        var profile = await profiles.GetProfileAsync(pni.ToServiceId(), cancellationToken: token).ConfigureAwait(false);
        if (profile.Profile.IdentityKey is not { } identity)
            throw new MalformedServiceResponseException("The PNI profile did not include its public identity key.");
        try
        {
            return IdentityKey.Deserialize(ServiceResponseMapper.DecodeBase64(identity));
        }
        catch (Exception error) when (error is CurveException or FormatException or SignalProtocolException)
        {
            throw new MalformedServiceResponseException("Invalid PNI identity key in the profile response.", error);
        }
    }

    /// <summary>Generates username candidates and returns the candidate reserved by the service.</summary>
    public async Task<Username> ReserveUsernameAsync(string nickname, NicknameLimits? limits = null,
        CancellationToken cancellationToken = default)
    {
        var choices = Username.GenerateCandidates(nickname, limits).Select(Username.Parse)
            .Select(username => (Username: username, Hash: username.Hash())).ToArray();
        var chosen = await account.ReserveUsernameAsync(choices.Select(choice => (ReadOnlyMemory<byte>)choice.Hash), cancellationToken)
            .ConfigureAwait(false);
        return choices.FirstOrDefault(choice => chosen.Span.SequenceEqual(choice.Hash)).Username ??
            throw new MalformedServiceResponseException("The username service reserved a hash outside the candidate list.");
    }

    /// <summary>Reserves an explicitly chosen nickname and discriminator.</summary>
    public async Task<Username> ReserveExactUsernameAsync(string nickname, string discriminator, NicknameLimits? limits = null,
        CancellationToken cancellationToken = default)
    {
        var candidate = Username.FromParts(nickname, discriminator, limits);
        byte[] hash = candidate.Hash();
        var chosen = await account.ReserveUsernameAsync([hash], cancellationToken).ConfigureAwait(false);
        if (!chosen.Span.SequenceEqual(hash))
            throw new MalformedServiceResponseException("The username service reserved a hash outside the candidate list.");
        return candidate;
    }

    /// <summary>Confirms a reservation using a proof and publishes a new encrypted username link.</summary>
    public async Task<AccountUsernameLink> ConfirmUsernameAsync(Username username, CancellationToken cancellationToken = default)
    {
        var link = UsernameLink.Create(username.ToString());
        var handle = await account.ConfirmUsernameAsync(username, link.GetEncryptedUsername(), cancellationToken).ConfigureAwait(false);
        return new(username, handle, ByteString.CopyFrom(link.GetEntropy()));
    }

    /// <summary>Reclaims a restored username and confirms a link using its saved entropy.</summary>
    public async Task<AccountUsernameLink> ReclaimUsernameAsync(AccountUsernameLink restored, CancellationToken cancellationToken = default)
    {
        var link = UsernameLink.Create(restored.Username.ToString(), restored.Entropy.Span);
        var handle = await account.ConfirmUsernameAsync(restored.Username, link.GetEncryptedUsername(), cancellationToken).ConfigureAwait(false);
        return new(restored.Username, handle, restored.Entropy);
    }

    /// <summary>Creates a new encrypted link, optionally retaining the prior handle and entropy.</summary>
    public async Task<AccountUsernameLink> SetUsernameLinkAsync(Username username, AccountUsernameLink? previous = null,
        CancellationToken cancellationToken = default)
    {
        ReadOnlySpan<byte> entropy = previous is null ? default : previous.Entropy.Span;
        var link = UsernameLink.Create(username.ToString(), entropy);
        var handle = await account.SetUsernameLinkAsync(link.GetEncryptedUsername(), previous is not null, cancellationToken)
            .ConfigureAwait(false);
        return new(username, handle, ByteString.CopyFrom(link.GetEntropy()));
    }

    /// <summary>Updates the username's capitalization and preserves its current link.</summary>
    public Task<AccountUsernameLink> UpdateUsernameDisplayAsync(Username updated, AccountUsernameLink previous,
        CancellationToken cancellationToken = default)
    {
        if (updated.Discriminator != previous.Username.Discriminator ||
            !string.Equals(updated.Nickname, previous.Username.Nickname, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Changing the username requires a new reservation.", nameof(updated));
        return SetUsernameLinkAsync(updated, previous, cancellationToken);
    }

    /// <summary>Decrypts a username link and resolves its username to the current account over anonymous chat.</summary>
    public async Task<UsernameLinkResolution?> ResolveUsernameLinkAsync(UsernameLinkComponents link,
        CancellationToken cancellationToken = default)
    {
        var api = usernames ?? throw new InvalidOperationException("The anonymous username service is required.");
        var username = await api.GetDecryptedUsernameFromLinkAsync(link.Handle, link.Entropy.Memory, cancellationToken)
            .ConfigureAwait(false);
        if (username is null)
            return null;
        return new(username, await api.GetAciByUsernameAsync(username, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Checks whether the device has received enough account state to verify its username.</summary>
    public static bool CanCheckUsernameConsistency(bool isLinkedDevice, long lastStorageSyncTime) =>
        !isLinkedDevice || lastStorageSyncTime > 0;

    /// <summary>Deletes the account's reserved username.</summary>
    public Task DeleteUsernameAsync(CancellationToken cancellationToken = default) => account.DeleteUsernameAsync(cancellationToken);

    /// <summary>Deletes the currently published username link.</summary>
    public Task DeleteUsernameLinkAsync(CancellationToken cancellationToken = default) => account.DeleteUsernameLinkAsync(cancellationToken);

    /// <summary>Fetches a versioned profile and authenticates its encrypted fields before returning them.</summary>
    public async Task<AccountProfile> GetProfileAsync(Aci recipient, ProfileKey key, bool requestCredential = false,
        SealedSendAuthorization? access = null, CancellationToken cancellationToken = default)
    {
        var result = await profiles.GetProfileAsync(recipient.ToServiceId(), key, requestCredential, access,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        var cipher = new ProfileCipher(key);
        var profile = result.Profile;
        string? DecryptText(string? value) => string.IsNullOrEmpty(value) ? null : cipher.DecryptString(ServiceResponseMapper.DecodeBase64(value));
        return new(DecryptText(profile.Name), DecryptText(profile.About), DecryptText(profile.AboutEmoji),
            string.IsNullOrEmpty(profile.PaymentAddress) ? null : ByteString.CopyFrom(cipher.DecryptWithLength(
                ServiceResponseMapper.DecodeBase64(profile.PaymentAddress))),
            cipher.DecryptBoolean(string.IsNullOrEmpty(profile.PhoneNumberSharing) ? null : ServiceResponseMapper.DecodeBase64(profile.PhoneNumberSharing)),
            profile.Avatar, result.Credential);
    }

    /// <summary>Writes encrypted versioned profile fields and uploads a new avatar if supplied.</summary>
    public async Task<string?> SetProfileAsync(Aci aci, ProfileKey key, ProfileFields fields, Stream? avatar = null,
        CdnUploads? cdn = null, string avatarContentType = "image/jpeg", bool keepAvatar = false,
        CancellationToken cancellationToken = default)
    {
        if (avatar is not null && (cdn is null || keepAvatar))
            throw new ArgumentException("Replacing an avatar requires a CDN uploader and keepAvatar disabled.", nameof(cdn));
        var form = await profiles.SetProfileAsync(aci, key, fields, hasAvatar: avatar is not null || keepAvatar, keepAvatar,
            cancellationToken).ConfigureAwait(false);
        return form is not null && avatar is not null
            ? await profiles.UploadAvatarAsync(cdn!, form, key, avatar, avatarContentType, cancellationToken).ConfigureAwait(false)
            : null;
    }

    /// <summary>Looks up contacts over the attested CDSI service and persists its new token before acknowledgement.</summary>
    public async Task<CdsiLookupResponse> DiscoverContactsAsync(CdsiLookupRequest request,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> saveToken, CancellationToken cancellationToken = default)
    {
        var service = cdsi ?? throw new InvalidOperationException("A contact discovery service is required.");
        var socket = authenticated ?? throw new InvalidOperationException("An authenticated chat socket is required.");
        var auth = await CdsiV2Service.GetAuthorizationAsync(socket, cancellationToken).ConfigureAwait(false);
        return await service.GetRegisteredUsersAsync(auth, request, saveToken, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Backs up the account master key and saves the resumable exposure state before finishing.</summary>
    public async Task BackupPinAsync(string pin, SvrKey masterKey, Func<Svr2BackupSession, CancellationToken, Task> save,
        uint maxTries = 10, CancellationToken cancellationToken = default)
    {
        var service = RequireSvr();
        var session = await service.UploadPinBackupAsync(pin, masterKey, maxTries, cancellationToken).ConfigureAwait(false);
        await save(session, cancellationToken).ConfigureAwait(false);
        await service.ResumeAsync(session, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Resumes exposure of a persisted PIN backup.</summary>
    public Task ResumePinBackupAsync(Svr2BackupSession session, CancellationToken cancellationToken = default) =>
        RequireSvr().ResumeAsync(session, cancellationToken);

    /// <summary>Restores the account master key with the supplied PIN and optional pre-registration credentials.</summary>
    public Task<(SvrKey Key, uint TriesRemaining)> RestorePinAsync(string pin, EnclaveAuth? authorization = null,
        CancellationToken cancellationToken = default) =>
        RequireSvr().RestoreAsync(pin, authorization, cancellationToken);

    /// <summary>Deletes the account from the service.</summary>
    public Task DeleteAccountAsync(CancellationToken cancellationToken = default) => account.DeleteAccountAsync(cancellationToken);

    private SecureValueRecoveryV2 RequireSvr() => svr ?? throw new InvalidOperationException("A Secure Value Recovery service is required.");
}
