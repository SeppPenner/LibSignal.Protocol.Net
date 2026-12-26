// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/accounts.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.ZkGroup;
using Account = LibSignal.Net.Grpc.Account;
using Challenge = LibSignal.Net.Grpc.Challenge;
using Common = LibSignal.Net.Grpc.Common;

namespace LibSignal.Net;

/// <summary>Identifiers for the authenticated account.</summary>
/// <param name="Aci">The account identifier.</param>
/// <param name="Pni">The optional phone-number identifier.</param>
/// <param name="PhoneNumber">The optional account phone number.</param>
/// <param name="UsernameHash">The optional 32-byte username hash.</param>
/// <param name="UsernameLinkHandle">The optional username link handle.</param>
public sealed record AccountIdentity(Aci Aci, Pni? Pni, E164? PhoneNumber, ByteString? UsernameHash, Guid? UsernameLinkHandle);

/// <summary>A report of the account data stored by the service.</summary>
/// <param name="Json">The report as JSON.</param>
/// <param name="Text">The report as plain text.</param>
public sealed record AccountDataReport(string Json, string Text);

/// <summary>The current badge and backup entitlements on the account.</summary>
/// <param name="Badges">The active badges.</param>
/// <param name="Backup">The backup entitlement, when present.</param>
public sealed record AccountEntitlements(IReadOnlyList<BadgeEntitlement> Badges, BackupEntitlement? Backup);

/// <summary>An active account badge.</summary>
/// <param name="BadgeId">The ID used to look up the badge in remote configuration.</param>
/// <param name="ExpirationEpochSeconds">The badge expiration in Unix seconds.</param>
/// <param name="Visible">Whether the badge is configured to be visible.</param>
public sealed record BadgeEntitlement(string BadgeId, ulong ExpirationEpochSeconds, bool Visible);

/// <summary>The current backup entitlement.</summary>
/// <param name="Level">The backup receipt level.</param>
/// <param name="ExpirationEpochSeconds">The entitlement expiration in Unix seconds.</param>
public sealed record BackupEntitlement(ulong Level, ulong ExpirationEpochSeconds);

public sealed partial class SignalGrpcClient
{
    /// <summary>Fetches the account's identifiers and validates the recognized identifier fields.</summary>
    public async Task<AccountIdentity> GetAccountIdentityAsync(CancellationToken cancellationToken = default)
    {
        var response = await GetAccountIdentityAsync(new Account.GetAccountIdentityRequest(), cancellationToken).ConfigureAwait(false);
        var identifiers = response.AccountIdentifiers ?? throw new InvalidDataException("Missing account identifiers.");
        Aci? aci = null;
        Pni? pni = null;
        foreach (var identifier in identifiers.ServiceIdentifiers)
        {
            if (identifier.Uuid.Length != 16 || identifier.IdentityType is not (Common.IdentityType.Aci or Common.IdentityType.Pni))
                continue;

            ServiceId serviceId = ChatConnection.ParseGrpcServiceId(identifier);
            if (serviceId.AsAci() is { } accountId)
                aci = aci is null ? accountId : throw new InvalidDataException("Multiple ACIs in account identifiers.");
            else if (serviceId.AsPni() is { } numberId)
                pni = pni is null ? numberId : throw new InvalidDataException("Multiple PNIs in account identifiers.");
        }

        if (aci is null)
            throw new InvalidDataException("Missing ACI in account identifiers.");
        E164? number = null;
        if (identifiers.E164.Length != 0)
        {
            try
            {
                number = E164.Parse(identifiers.E164);
            }
            catch (Exception error) when (error is FormatException or OverflowException or ArgumentOutOfRangeException)
            {
                throw new InvalidDataException("Invalid E.164 number in account identifiers.", error);
            }
        }

        if (identifiers.UsernameHash.Length is not (0 or 32))
            throw new InvalidDataException("Invalid username hash length.");
        if (identifiers.UsernameLinkHandle.Length is not (0 or 16))
            throw new InvalidDataException("Invalid username link handle length.");
        Guid? handle = identifiers.UsernameLinkHandle.IsEmpty ? null : new Guid(identifiers.UsernameLinkHandle.Span, bigEndian: true);
        return new AccountIdentity(aci.Value, pni, number, identifiers.UsernameHash.IsEmpty ? null : identifiers.UsernameHash, handle);
    }

    /// <summary>Registers a fresh credential key and returns it with the server's rotation ID.</summary>
    public Task<(ZkCredentialKeyPair KeyPair, long RotationId)> SetZkCredentialKeyAsync(CancellationToken cancellationToken = default) =>
        SetZkCredentialKeyAsync(RandomNumberGenerator.GetBytes(32), cancellationToken);

    internal async Task<(ZkCredentialKeyPair KeyPair, long RotationId)> SetZkCredentialKeyAsync(
        ReadOnlyMemory<byte> randomness, CancellationToken cancellationToken)
    {
        var pair = ZkCredentialKeyPair.Generate(randomness.Span);
        var request = new Account.SetZkCredentialKeyRequest { PublicKey = ByteString.CopyFrom(pair.GetPublicKey().Serialize()) };
        var response = await SetZkCredentialKeyAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.RotationId is 0 or > long.MaxValue)
            throw new InvalidDataException("Invalid credential key rotation ID.");
        return (pair, (long)response.RotationId);
    }

    /// <summary>Retrieves the account data report in both formats.</summary>
    public async Task<AccountDataReport> GetAccountDataReportAsync(CancellationToken cancellationToken = default)
    {
        var response = await GetAccountDataReportAsync(new Account.GetAccountDataReportRequest(), cancellationToken).ConfigureAwait(false);
        if (response.Json.Length == 0 || response.Text.Length == 0)
            throw new InvalidDataException("Missing account data report format.");
        return new AccountDataReport(response.Json, response.Text);
    }

    /// <summary>Deletes the authenticated account. A disconnect can occur before the response arrives.</summary>
    public Task DeleteAccountAsync(CancellationToken cancellationToken = default) =>
        DeleteAccountAsync(new Account.DeleteAccountRequest(), cancellationToken);

    /// <summary>Sets the account's registration lock using the token derived from the SVR key.</summary>
    public Task SetRegistrationLockAsync(SvrKey svrKey, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(svrKey);
        return SetRegistrationLockAsync(new Account.SetRegistrationLockRequest
        {
            RegistrationLock = ByteString.CopyFrom(svrKey.DeriveRegistrationLock()),
        }, cancellationToken);
    }

    /// <summary>Clears the account's registration lock.</summary>
    public Task ClearRegistrationLockAsync(CancellationToken cancellationToken = default) =>
        ClearRegistrationLockAsync(new Account.ClearRegistrationLockRequest(), cancellationToken);

    /// <summary>Sets the registration recovery password derived from the SVR key.</summary>
    public Task SetRegistrationRecoveryPasswordAsync(SvrKey svrKey, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(svrKey);
        return SetRegistrationRecoveryPasswordAsync(svrKey.DeriveRegistrationRecoveryPassword(), cancellationToken);
    }

    /// <summary>Sets an already-derived registration recovery password.</summary>
    public Task SetRegistrationRecoveryPasswordAsync(ReadOnlyMemory<byte> password, CancellationToken cancellationToken = default)
    {
        if (password.Length != 32)
            throw new ArgumentException("Expected a 32-byte registration recovery password.", nameof(password));
        return SetRegistrationRecoveryPasswordAsync(new Account.SetRegistrationRecoveryPasswordRequest
        {
            RegistrationRecoveryPassword = ByteString.CopyFrom(password.Span),
        }, cancellationToken);
    }

    /// <summary>Sets whether contact discovery can find the account by phone number.</summary>
    public Task SetDiscoverableByPhoneNumberAsync(bool discoverable, CancellationToken cancellationToken = default) =>
        SetDiscoverableByPhoneNumberAsync(new Account.SetDiscoverableByPhoneNumberRequest
        {
            DiscoverableByPhoneNumber = discoverable,
        }, cancellationToken);

    /// <summary>Gets the account's active badge and backup entitlements.</summary>
    public async Task<AccountEntitlements> GetEntitlementsAsync(CancellationToken cancellationToken = default)
    {
        var response = await GetEntitlementsAsync(new Account.GetEntitlementsRequest(), cancellationToken).ConfigureAwait(false);
        var badges = response.Badges.Select(badge => badge.BadgeId.Length == 0
            ? throw new InvalidDataException("Missing badge ID.")
            : new BadgeEntitlement(badge.BadgeId, badge.ExpirationEpochSeconds, badge.Visible)).ToArray();
        var backup = response.Backup is { } entitlement ? new BackupEntitlement(entitlement.Level, entitlement.ExpirationEpochSeconds) : null;
        return new AccountEntitlements(Array.AsReadOnly(badges), backup);
    }

    /// <summary>Gets the recognized capabilities for the authenticated account.</summary>
    public async Task<IReadOnlySet<Common.DeviceCapability>> GetAccountCapabilitiesAsync(CancellationToken cancellationToken = default)
    {
        var response = await GetAccountCapabilitiesAsync(new Account.GetCapabilitiesRequest(), cancellationToken).ConfigureAwait(false);
        return ParseAccountCapabilities(response.Capabilities);
    }

    /// <summary>Answers a rate-limit challenge with the proof from a push notification.</summary>
    public Task<bool> AnswerPushChallengeAsync(string token, string challenge, CancellationToken cancellationToken = default) =>
        AnswerChallengeCoreAsync(new Challenge.AnswerChallengeRequest { Token = token, Push = new() { Challenge = challenge } }, cancellationToken);

    /// <summary>Answers a rate-limit challenge with a solved CAPTCHA.</summary>
    public Task<bool> AnswerCaptchaChallengeAsync(string token, string captcha, CancellationToken cancellationToken = default) =>
        AnswerChallengeCoreAsync(new Challenge.AnswerChallengeRequest { Token = token, Captcha = new() { Captcha = captcha } }, cancellationToken);

    private async Task<bool> AnswerChallengeCoreAsync(Challenge.AnswerChallengeRequest request, CancellationToken cancellationToken) =>
        (await AnswerChallengeAsync(request, cancellationToken).ConfigureAwait(false)).Success;

    internal static IReadOnlySet<Common.DeviceCapability> ParseAccountCapabilities(Account.Capabilities? capabilities) =>
        (capabilities ?? throw new InvalidDataException("Missing account capabilities.")).Capabilities_
            .Where(value => value != Common.DeviceCapability.Unspecified && Enum.IsDefined(value)).ToFrozenSet();
}
