// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/network/src/main/java/org/signal/network/api/LinkDeviceApi.kt,
// app/src/main/java/org/thoughtcrime/securesms/linkdevice/LinkDeviceRepository.kt and
// app/src/main/java/org/thoughtcrime/securesms/registration/data/RegistrationRepository.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Provisioning;
using LibSignal.Service.Crypto;
using LibSignal.Service.Keys;
using LibSignal.Service.Proto.Provisioning;
using LibSignal.Service.Provisioning;
using LibSignal.Service.Registration;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Link;

/// <summary>Authenticated account material transferred from the primary device to a linking device.</summary>
/// <param name="Aci">The account identifier.</param>
/// <param name="AciIdentity">The account's identity key pair.</param>
/// <param name="ProfileKey">The existing account profile key.</param>
/// <param name="Pni">The phone-number identifier when present.</param>
/// <param name="PniIdentity">The phone-number identity key pair when present.</param>
/// <param name="Number">The primary account's phone number.</param>
/// <param name="ReadReceipts">The primary account's read-receipt setting, when specified.</param>
/// <param name="Entropy">The account entropy pool, when supplied.</param>
/// <param name="MediaRootKey">The separate key for archived media.</param>
/// <param name="EphemeralBackupKey">The temporary key for a link and sync archive.</param>
/// <param name="AuthCredentialSalt">The group credential salt for an account without a PNI.</param>
public sealed record ProvisioningAccount(Aci Aci, IdentityKeyPair AciIdentity, ProfileKey ProfileKey,
    Pni? Pni = null, IdentityKeyPair? PniIdentity = null, E164? Number = null, bool? ReadReceipts = null,
    AccountEntropyPool? Entropy = null, BackupKey? MediaRootKey = null, ByteString? EphemeralBackupKey = null,
    ByteString? AuthCredentialSalt = null)
{
    /// <summary>Returns the ephemeral backup key supplied for link and sync, when available.</summary>
    public BackupKey? GetTransferArchiveKey() => EphemeralBackupKey is { } key ? new BackupKey(key.Span) : null;

    /// <summary>Builds a typed provisioning message with the service's one-use verification code.</summary>
    public ProvisionMessage ToMessage(string verificationCode, string? userAgent = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(verificationCode);
        if (Pni.HasValue != (PniIdentity is not null))
            throw new InvalidOperationException("The PNI and its identity key pair must be supplied together.");
        var message = new ProvisionMessage
        {
            Aci = Aci.ToString(),
            AciBinary = ByteString.CopyFrom(Aci.ToBinary()),
            AciIdentityKeyPublic = ByteString.CopyFrom(AciIdentity.IdentityKey.Serialize()),
            AciIdentityKeyPrivate = ByteString.CopyFrom(AciIdentity.PrivateKey.Serialize()),
            ProvisioningCode = verificationCode,
            ProfileKey = ByteString.CopyFrom(ProfileKey.Serialize()),
            ProvisioningVersion = (uint)ProvisioningVersion.Current
        };
        if (Pni is { } pni && PniIdentity is { } pniIdentity)
        {
            message.Pni = pni.Uuid.ToString("D");
            message.PniBinary = ByteString.CopyFrom(pni.Uuid.ToByteArray(bigEndian: true));
            message.PniIdentityKeyPublic = ByteString.CopyFrom(pniIdentity.IdentityKey.Serialize());
            message.PniIdentityKeyPrivate = ByteString.CopyFrom(pniIdentity.PrivateKey.Serialize());
        }
        if (Number is { } number) message.Number = number.ToString();
        if (userAgent is not null) message.UserAgent = userAgent;
        if (ReadReceipts is { } readReceipts) message.ReadReceipts = readReceipts;
        if (Entropy is { } entropy) message.AccountEntropyPool = entropy.ToString();
        if (MediaRootKey is { } mediaRoot) message.MediaRootBackupKey = ByteString.CopyFrom(mediaRoot.Serialize());
        if (EphemeralBackupKey is { } backupKey)
        {
            if (backupKey.Length != BackupKey.Length)
                throw new InvalidOperationException("The link and sync backup key must be 32 bytes.");
            message.EphemeralBackupKey = backupKey;
        }
        if (AuthCredentialSalt is { } salt) message.AuthCredentialSalt = salt;
        return message;
    }

    /// <summary>Validates identifiers, key pairs and settings in a message from an authenticated provisioning exchange.</summary>
    public static ProvisioningAccount FromMessage(ProvisionMessage message)
    {
        if (message.HasProvisioningVersion && message.ProvisioningVersion > (uint)ProvisioningVersion.Current)
            throw new InvalidDataException("This provisioning message requires a newer client.");
        if (message.HasEphemeralBackupKey && message.EphemeralBackupKey.Length != BackupKey.Length)
            throw new InvalidDataException("Invalid link and sync backup key.");
        var aci = ServiceIdentifiers.ParseAci(message.Aci, message.AciBinary.Span) ??
            throw new InvalidDataException("A provisioning message must contain an ACI.");
        var pni = ServiceIdentifiers.ParsePni(message.Pni, message.PniBinary.Span);
        if (aci.Uuid == Guid.Empty || pni?.Uuid == Guid.Empty ||
            pni.HasValue != message.HasPniIdentityKeyPrivate || pni.HasValue != message.HasPniIdentityKeyPublic ||
            (message.HasPni || message.HasPniBinary) && pni is null)
            throw new InvalidDataException("A provisioning message has inconsistent identity fields.");

        return new(aci, ReadPair(message.AciIdentityKeyPublic, message.AciIdentityKeyPrivate), new ProfileKey(message.ProfileKey.Span),
            pni, pni is null ? null : ReadPair(message.PniIdentityKeyPublic, message.PniIdentityKeyPrivate),
            message.HasNumber ? E164.Parse(message.Number) : null, message.HasReadReceipts ? message.ReadReceipts : null,
            message.HasAccountEntropyPool ? AccountEntropyPool.Parse(message.AccountEntropyPool) : null,
            message.HasMediaRootBackupKey ? new BackupKey(message.MediaRootBackupKey.Span) : null,
            message.HasEphemeralBackupKey ? message.EphemeralBackupKey : null,
            message.HasAuthCredentialSalt ? message.AuthCredentialSalt : null);
    }

    /// <inheritdoc/>
    public override string ToString() => nameof(ProvisioningAccount);

    private static IdentityKeyPair ReadPair(ByteString publicKey, ByteString privateKey)
    {
        var pair = KeyPair.FromPublicAndPrivate(publicKey.Span, privateKey.Span);
        if (!pair.PublicKey.Equals(pair.PrivateKey.GetPublicKey()))
            throw new InvalidDataException("A provisioned public key does not correspond to its private key.");
        return IdentityKeyPair.FromKeyPair(pair);
    }
}

/// <summary>Device-specific credentials and prekeys prepared to claim a provisioning message.</summary>
/// <param name="Account">The primary account's authenticated provisioning data.</param>
/// <param name="VerificationCode">The one-use link code received from the primary device.</param>
/// <param name="Password">The linking device's generated authentication password.</param>
/// <param name="Aci">The prepared device keys for the ACI.</param>
/// <param name="Pni">The prepared device keys for the PNI, if present.</param>
public sealed record PreparedDeviceLink(ProvisioningAccount Account, string VerificationCode, string Password,
    PreparedDeviceIdentity Aci, PreparedDeviceIdentity? Pni)
{
    /// <summary>Gets the secondary's 64-byte linking secrets blob for hybrid provisioning, when available.</summary>
    public ByteString? LinkingSecretsBlob { get; private init; }

    /// <summary>Uses the provisioned identity keys to generate this device's own signed prekeys and credentials.</summary>
    public static PreparedDeviceLink FromMessage(ProvisionMessage message, TimeProvider? timeProvider = null)
    {
        if (string.IsNullOrWhiteSpace(message.ProvisioningCode))
            throw new InvalidDataException("The provisioning message lacks a verification code.");
        var account = ProvisioningAccount.FromMessage(message);
        return new(account, message.ProvisioningCode, Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)),
            PreparedDeviceIdentity.Generate(account.AciIdentity, timeProvider),
            account.PniIdentity is { } pni ? PreparedDeviceIdentity.Generate(pni, timeProvider) : null);
    }

    /// <summary>Waits for the trusted legacy provisioning stream and prepares keys for claiming the new device.</summary>
    public static async Task<PreparedDeviceLink> ReceiveAsync(ProvisioningSocket socket,
        CancellationToken cancellationToken = default) =>
        FromMessage(await socket.ReceiveLinkMessageAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Waits for the trusted hybrid provisioning stream and prepares keys for claiming the new device.</summary>
    public static async Task<PreparedDeviceLink> ReceiveAsync(SignalProvisioningSession session)
    {
        var received = await session.ReceiveAsync().ConfigureAwait(false);
        return FromMessage(ProvisionMessage.Parser.ParseFrom(received.Message)) with
        {
            LinkingSecretsBlob = ByteString.CopyFrom(
                ProvisioningLinkingSecrets.Append([], received.ProvisionTimeSecret, received.SecondaryUid)),
        };
    }

    /// <summary>Claims the linked device with the prepared keys and encrypted device name.</summary>
    public async Task<DeviceId> RegisterAsync(RegistrationApiV2 api, string? name, bool fetchesMessages,
        IReadOnlyDictionary<string, bool>? capabilities = null, string? fcmToken = null, CancellationToken cancellationToken = default)
    {
        var attributes = new RegistrationDeviceAttributesV2(fetchesMessages, checked((int)Aci.RegistrationId), checked((int?)Pni?.RegistrationId),
            name is null ? null : Convert.ToBase64String(DeviceNameCipher.Encrypt(Encoding.UTF8.GetBytes(name), Aci.Identity.PublicKey)), capabilities);
        var response = await api.RegisterLinkedDeviceAsync(Account.Aci, Password, VerificationCode, attributes,
            Aci.ToRegistrationKeys(), Pni?.ToRegistrationKeys(), fcmToken, cancellationToken).ConfigureAwait(false);
        var id = new DeviceId(response.DeviceId);
        return id.Value == 1 ? throw new InvalidDataException("The link service assigned the primary device ID.") : id;
    }

    /// <summary>Installs the linked device's identities in memory after registration.</summary>
    public async Task<InMemorySignalServiceDataStore> CreateStoresAsync(IPreKeyRefreshStateStore? metadata = null)
    {
        var aciStore = new InMemorySignalServiceAccountDataStore(Aci.Identity, Aci.RegistrationId) { IsMultiDevice = true };
        await Aci.InstallAsync(aciStore).ConfigureAwait(false);
        InMemorySignalServiceAccountDataStore? pniStore = null;
        if (metadata is not null)
            await metadata.SaveAsync(Account.Aci.ToServiceId(), Aci.CreateRegisteredPreKeyState()).ConfigureAwait(false);
        if (Pni is { } phone && Account.Pni is { } id)
        {
            pniStore = new InMemorySignalServiceAccountDataStore(phone.Identity, phone.RegistrationId) { IsMultiDevice = true };
            await phone.InstallAsync(pniStore).ConfigureAwait(false);
            if (metadata is not null)
                await metadata.SaveAsync(id.ToServiceId(), phone.CreateRegisteredPreKeyState()).ConfigureAwait(false);
        }

        return new(Account.Aci, aciStore, Account.Pni, pniStore);
    }

    /// <inheritdoc/>
    public override string ToString() => nameof(PreparedDeviceLink);
}
