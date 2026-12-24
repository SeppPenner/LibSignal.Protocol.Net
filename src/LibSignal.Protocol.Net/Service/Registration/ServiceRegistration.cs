// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/network/src/main/java/org/signal/network/api/RegistrationApiV2.kt and
// app/src/main/java/org/thoughtcrime/securesms/registration/data/RegistrationRepository.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service.Keys;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Registration;

/// <summary>Private device key material prepared before a registration, provisioning or number change request.</summary>
/// <param name="Identity">The local identity key pair.</param>
/// <param name="RegistrationId">The local device's protocol registration identifier.</param>
/// <param name="SignedPreKey">The initial signed Curve25519 prekey.</param>
/// <param name="LastResortPreKey">The initial last-resort KEM prekey.</param>
public sealed record PreparedDeviceIdentity(IdentityKeyPair Identity, uint RegistrationId, SignedPreKeyRecord SignedPreKey,
    KyberPreKeyRecord LastResortPreKey)
{
    /// <summary>Generates the initial signed key material for a new or provisioned device identity.</summary>
    public static PreparedDeviceIdentity Generate(IdentityKeyPair? identity = null, TimeProvider? timeProvider = null)
    {
        identity ??= IdentityKeyPair.Generate();
        var now = Timestamp.FromDateTimeOffset((timeProvider ?? TimeProvider.System).GetUtcNow());
        return new(identity, (uint)RandomNumberGenerator.GetInt32(1, 16_384),
            PreKeyRefreshService.GenerateSigned(PreKeyRefreshService.RandomKeyId(), now, identity.PrivateKey),
            PreKeyRefreshService.GenerateKyber(PreKeyRefreshService.RandomKeyId(), now, identity.PrivateKey));
    }

    /// <summary>Returns the public key material sent to the registration service.</summary>
    public RegistrationPreKeyCollection ToRegistrationKeys() => new(Identity.IdentityKey.Serialize(),
        new RegistrationPreKey(SignedPreKey.Id, SignedPreKey.PublicKey.Serialize(), SignedPreKey.Signature),
        new RegistrationPreKey(LastResortPreKey.Id, LastResortPreKey.PublicKey.Serialize(), LastResortPreKey.Signature));

    /// <summary>Installs the initial private prekeys into the matching identity store.</summary>
    public async Task InstallAsync(ISignalServiceAccountDataStore store)
    {
        if ((await store.GetIdentityKeyPairAsync().ConfigureAwait(false)).IdentityKey != Identity.IdentityKey ||
            await store.GetLocalRegistrationIdAsync().ConfigureAwait(false) != RegistrationId)
            throw new ArgumentException("The destination store must belong to this device identity.", nameof(store));
        await store.SaveSignedPreKeyAsync(SignedPreKey.Id, SignedPreKey).ConfigureAwait(false);
        await store.SaveLastResortKyberPreKeyAsync(LastResortPreKey.Id, LastResortPreKey).ConfigureAwait(false);
    }

    /// <summary>Creates confirmed metadata after the server activates these initial keys.</summary>
    public PreKeyRefreshState CreateRegisteredPreKeyState() => new(PreKeyRefreshService.RandomKeyId(),
        PreKeyRefreshService.Advance(SignedPreKey.Id, 1), PreKeyRefreshService.Advance(LastResortPreKey.Id, 1),
        SignedPreKey.Id, LastResortPreKey.Id, SignedPreKey.Timestamp.ToDateTimeOffset(), LastResortPreKey.Timestamp.ToDateTimeOffset());

    /// <inheritdoc/>
    public override string ToString() => nameof(PreparedDeviceIdentity);
}

/// <summary>Locally generated registration material that can be saved before making the registration request.</summary>
/// <param name="Password">The generated service authentication password.</param>
/// <param name="Aci">The prepared account identity.</param>
/// <param name="Pni">The prepared phone-number identity.</param>
/// <param name="ProfileKey">The account's initial profile key.</param>
/// <param name="Entropy">The account entropy pool used for recovery and backup derivations.</param>
public sealed record PreparedPhoneRegistration(string Password, PreparedDeviceIdentity Aci, PreparedDeviceIdentity Pni,
    ProfileKey ProfileKey, AccountEntropyPool Entropy)
{
    /// <summary>Prepares independent ACI and PNI identities for a new account.</summary>
    public static PreparedPhoneRegistration Generate(TimeProvider? timeProvider = null) =>
        new(Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)), PreparedDeviceIdentity.Generate(timeProvider: timeProvider),
            PreparedDeviceIdentity.Generate(timeProvider: timeProvider), new ProfileKey(RandomNumberGenerator.GetBytes(32)),
            AccountEntropyPool.Generate());

    /// <summary>Registers a phone number using a recovery password and an optional restored registration-lock key.</summary>
    public Task<RegisteredAccountV2> RegisterWithRecoveryAsync(RegistrationApiV2 api, E164 number, string recoveryPassword,
        RegistrationAccountAttributesV2 attributes, SvrKey? lockKey = null, string? fcmToken = null,
        bool skipDeviceTransfer = false, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(recoveryPassword);
        if (lockKey is not null)
            attributes = attributes with { RegistrationLock = Convert.ToHexStringLower(lockKey.DeriveRegistrationLock()) };
        var request = CreateRequest(number, attributes, fcmToken, skipDeviceTransfer) with { RecoveryPassword = recoveryPassword };
        return api.RegisterAccountAsync(request, cancellationToken);
    }

    internal RegisterAccountV2Request CreateRequest(E164 number, RegistrationAccountAttributesV2 attributes, string? fcmToken,
        bool skipDeviceTransfer) =>
        new(Password, attributes with
        {
            RegistrationId = checked((int)Aci.RegistrationId), PniRegistrationId = checked((int)Pni.RegistrationId),
            UnidentifiedAccessKey = ProfileKey.DeriveAccessKey()
        }, Aci.ToRegistrationKeys(), number, Pni.ToRegistrationKeys(), FcmToken: fcmToken, SkipDeviceTransfer: skipDeviceTransfer);

    /// <summary>Installs the registered account material in memory and persists initial prekey metadata when requested.</summary>
    public async Task<InMemorySignalServiceDataStore> CreateStoresAsync(RegisteredAccountV2 registered,
        IPreKeyRefreshStateStore? metadata = null)
    {
        if (registered.Aci == Guid.Empty || registered.Pni is not { } pni || pni == Guid.Empty)
            throw new MalformedServiceResponseException("Phone registration did not return valid ACI and PNI identifiers.");
        var aci = new Aci(registered.Aci);
        var phone = new Pni(pni);
        var aciStore = new InMemorySignalServiceAccountDataStore(Aci.Identity, Aci.RegistrationId);
        var pniStore = new InMemorySignalServiceAccountDataStore(Pni.Identity, Pni.RegistrationId);
        await Aci.InstallAsync(aciStore).ConfigureAwait(false);
        await Pni.InstallAsync(pniStore).ConfigureAwait(false);
        if (metadata is not null)
        {
            await metadata.SaveAsync(aci.ToServiceId(), Aci.CreateRegisteredPreKeyState()).ConfigureAwait(false);
            await metadata.SaveAsync(phone.ToServiceId(), Pni.CreateRegisteredPreKeyState()).ConfigureAwait(false);
        }
        return new(aci, aciStore, phone, pniStore);
    }

    /// <inheritdoc/>
    public override string ToString() => nameof(PreparedPhoneRegistration);
}

/// <summary>A phone number verification session with operations for challenges, codes and account registration.</summary>
public sealed class ServiceRegistrationSession
{
    private readonly RegistrationApiV2 api;
    private readonly SemaphoreSlim mutex = new(1);

    private ServiceRegistrationSession(RegistrationApiV2 api, E164 number, RegistrationSessionResponseV2 response) =>
        (this.api, Number, State) = (api, number, response);

    /// <summary>The phone number being verified.</summary>
    public E164 Number { get; }

    /// <summary>The latest verification state received for the session.</summary>
    public RegistrationSessionResponseV2 State { get; private set; }

    /// <summary>Opens a verification session with the phone number and optional push token.</summary>
    public static async Task<ServiceRegistrationSession> StartAsync(RegistrationApiV2 api, E164 number, string? pushToken = null,
        CancellationToken cancellationToken = default) =>
        new(api, number, await api.CreateSessionAsync(number, pushToken, cancellationToken: cancellationToken).ConfigureAwait(false));

    /// <summary>Reopens a verification session from an ID previously saved by the client.</summary>
    public static async Task<ServiceRegistrationSession> ResumeAsync(RegistrationApiV2 api, E164 number, string sessionId,
        CancellationToken cancellationToken = default) =>
        new(api, number, await api.GetSessionAsync(sessionId, cancellationToken).ConfigureAwait(false));

    /// <summary>Reuses a saved verification session for the same number or restarts an expired session.</summary>
    public static async Task<ServiceRegistrationSession> StartOrResumeAsync(RegistrationApiV2 api, E164 number,
        string? savedSessionId, E164? savedNumber, string? pushToken = null, string? mcc = null, string? mnc = null,
        CancellationToken cancellationToken = default)
    {
        if (!string.IsNullOrEmpty(savedSessionId) && savedNumber == number)
        {
            try
            {
                return await ResumeAsync(api, number, savedSessionId, cancellationToken).ConfigureAwait(false);
            }
            catch (RegistrationV2StatusException error) when (error.Failure == RegistrationV2Failure.SessionNotFound)
            {
            }
        }
        var created = await api.CreateSessionAsync(number, pushToken, mcc, mnc, cancellationToken).ConfigureAwait(false);
        return new(api, number, created);
    }

    /// <summary>Submits a captcha or push challenge response for this session.</summary>
    public Task<RegistrationSessionResponseV2> SubmitChallengeAsync(string? captcha = null, string? pushChallenge = null,
        string? pushToken = null, CancellationToken cancellationToken = default) =>
        UpdateAsync((id, token) => api.UpdateSessionAsync(id, pushToken, captcha, pushChallenge, cancellationToken: token), cancellationToken);

    /// <summary>Requests delivery of a verification code by SMS or voice.</summary>
    public Task<RegistrationSessionResponseV2> RequestCodeAsync(VerificationTransport transport, string? acceptLanguage = null,
        CancellationToken cancellationToken = default) =>
        UpdateAsync((id, token) => api.RequestCodeAsync(id, transport, acceptLanguage: acceptLanguage, cancellationToken: token), cancellationToken);

    /// <summary>Submits the verification code and records the returned session state.</summary>
    public Task<RegistrationSessionResponseV2> VerifyCodeAsync(string code, CancellationToken cancellationToken = default) =>
        UpdateAsync((id, token) => api.VerifyCodeAsync(id, code, token), cancellationToken);

    /// <summary>Registers a verified session using device key material and capabilities prepared by the app.</summary>
    public async Task<RegisteredAccountV2> RegisterAsync(PreparedPhoneRegistration prepared, RegistrationAccountAttributesV2 attributes,
        string? fcmToken = null, bool skipDeviceTransfer = false, CancellationToken cancellationToken = default)
    {
        await mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!State.Metadata.Verified)
                throw new InvalidOperationException("The session must be verified before registering the account.");
            var request = prepared.CreateRequest(Number, attributes, fcmToken, skipDeviceTransfer) with
            {
                SessionId = State.Metadata.Id
            };
            return await api.RegisterAccountAsync(request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            mutex.Release();
        }
    }

    private async Task<RegistrationSessionResponseV2> UpdateAsync(
        Func<string, CancellationToken, Task<RegistrationSessionResponseV2>> update, CancellationToken token)
    {
        await mutex.WaitAsync(token).ConfigureAwait(false);
        try
        {
            var response = await update(State.Metadata.Id, token).ConfigureAwait(false);
            State = response;
            return response;
        }
        catch (RegistrationV2StatusException error) when (error.Session is not null)
        {
            if (error.Session.Metadata.Id == State.Metadata.Id)
                State = error.Session;
            throw;
        }
        finally
        {
            mutex.Release();
        }
    }
}
