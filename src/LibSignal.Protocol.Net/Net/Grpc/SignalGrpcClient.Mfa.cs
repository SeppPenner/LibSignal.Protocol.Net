// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/accounts.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using Account = LibSignal.Net.Grpc.Account;
using GrpcMfaKeyType = LibSignal.Net.Grpc.Account.ListMfaKeysResponse.Types.MfaKeyMetadata.Types.MfaKeyType;

namespace LibSignal.Net;

/// <summary>An account-specific MFA key ID assigned by the service.</summary>
public readonly record struct MfaKeyId
{
    /// <summary>Creates an MFA key ID in the range from 0 through 127.</summary>
    public MfaKeyId(uint value)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(value, 127u);
        Value = value;
    }

    /// <summary>The account-specific numeric ID.</summary>
    public uint Value { get; }
}

/// <summary>The supported types of confirmed MFA key.</summary>
public enum MfaKeyKind
{
    /// <summary>A kind unrecognized by this version of the library.</summary>
    Unknown,
    /// <summary>A time-based one-time password key.</summary>
    Totp,
    /// <summary>A WebAuthn credential.</summary>
    WebAuthn,
}

/// <summary>Application failures returned by the account's MFA service.</summary>
public enum MfaFailure
{
    /// <summary>The account has reached its limit on TOTP keys.</summary>
    TooManyTotpKeys,
    /// <summary>The account has reached its limit on MFA keys.</summary>
    TooManyMfaKeys,
    /// <summary>The pending key's one-time password failed verification.</summary>
    OneTimePasswordNotVerified,
    /// <summary>The WebAuthn registration ceremony failed verification.</summary>
    WebAuthnRegistrationUnsuccessful,
    /// <summary>The account has no confirmed key with the supplied ID.</summary>
    KeyNotFound,
    /// <summary>The submitted credential failed verification.</summary>
    VerificationFailed,
}

/// <summary>A confirmed service rejection of an MFA operation.</summary>
public sealed class MfaException : IOException
{
    internal MfaException(MfaFailure reason) : base($"The MFA service returned {reason}.") => Reason = reason;

    /// <summary>The application failure returned by the service.</summary>
    public MfaFailure Reason { get; }
}

/// <summary>Parameters for generating verification codes with a TOTP key.</summary>
/// <param name="Algorithm">The HMAC algorithm name.</param>
/// <param name="PasswordLength">The length of a verification code in digits.</param>
/// <param name="TimeStepSeconds">The time step in seconds.</param>
public sealed record TotpParameters(string Algorithm, uint PasswordLength, uint TimeStepSeconds);

/// <summary>A TOTP key that requires confirmation before use on the account.</summary>
/// <param name="Key">The raw key.</param>
/// <param name="Parameters">The code generator parameters.</param>
public sealed record PendingTotpKey(ByteString Key, TotpParameters Parameters);

/// <summary>Parameters to pass to an authenticator during WebAuthn registration.</summary>
/// <param name="UserHandle">The account handle for the authenticator.</param>
/// <param name="AllowedAlgorithms">The supported COSE algorithm IDs.</param>
/// <param name="ExcludedCredentialIds">Credentials already registered on the account.</param>
public sealed record WebAuthnCreateParameters(ByteString UserHandle, IReadOnlyList<int> AllowedAlgorithms,
    IReadOnlyList<ByteString> ExcludedCredentialIds);

/// <summary>Parameters to pass to an authenticator during WebAuthn verification.</summary>
/// <param name="Challenge">The challenge to be signed by the authenticator.</param>
/// <param name="Timeout">The estimated lifetime of the challenge.</param>
/// <param name="AllowedCredentialIds">Credentials that may answer the challenge.</param>
public sealed record WebAuthnAuthenticationParameters(ByteString Challenge, TimeSpan Timeout,
    IReadOnlyList<ByteString> AllowedCredentialIds);

/// <summary>The verification factors available for the account.</summary>
/// <param name="HasTotp">Whether the account can verify a TOTP code.</param>
/// <param name="WebAuthn">The authenticator challenge information when WebAuthn is available.</param>
public sealed record MfaVerificationParameters(bool HasTotp, WebAuthnAuthenticationParameters? WebAuthn);

/// <summary>A confirmed key and the result of reading its stored metadata.</summary>
/// <param name="Id">The ID of the key on the account.</param>
/// <param name="Kind">The kind of key.</param>
/// <param name="Metadata">The authenticated metadata when it could be read.</param>
/// <param name="MetadataError">The error reading malformed metadata or authenticating it with the supplied SVR key.</param>
public sealed record ConfirmedMfaKey(MfaKeyId Id, MfaKeyKind Kind, MfaMetadata? Metadata, Exception? MetadataError);

public sealed partial class SignalGrpcClient
{
    /// <summary>Generates a pending TOTP key and verifies its code generator parameters.</summary>
    public async Task<PendingTotpKey> GenerateTotpKeyAsync(CancellationToken cancellationToken = default)
    {
        var response = await GenerateTotpKeyAsync(new Account.GenerateTotpKeyRequest(), cancellationToken).ConfigureAwait(false);
        if (response.TooManyTotpKeys is not null)
            throw new MfaException(MfaFailure.TooManyTotpKeys);
        if (response.TooManyMfaKeys is not null)
            throw new MfaException(MfaFailure.TooManyMfaKeys);
        var key = response.KeyGenerated ?? throw new InvalidDataException("Missing TOTP key response.");
        var parameters = key.TotpParameters ?? throw new InvalidDataException("Missing TOTP parameters.");
        if (parameters.PasswordLength is 0 or > int.MaxValue || parameters.TimeStepSeconds is 0 or > int.MaxValue)
            throw new InvalidDataException("Unreasonable TOTP parameters.");
        return new PendingTotpKey(key.Key, new TotpParameters(parameters.Algorithm, parameters.PasswordLength, parameters.TimeStepSeconds));
    }

    /// <summary>Confirms a pending TOTP key and stores encrypted metadata for it.</summary>
    public Task<MfaKeyId> ConfirmTotpKeyAsync(uint password, MfaMetadata metadata, SvrKey svrKey,
        CancellationToken cancellationToken = default) =>
        ConfirmTotpKeyAsync(password, metadata, svrKey, RandomNumberGenerator.GetBytes(16), cancellationToken);

    internal async Task<MfaKeyId> ConfirmTotpKeyAsync(uint password, MfaMetadata metadata, SvrKey svrKey,
        ReadOnlyMemory<byte> iv, CancellationToken cancellationToken)
    {
        var response = await ConfirmTotpKeyAsync(new Account.ConfirmTotpKeyRequest
        {
            OneTimePassword = password,
            MetadataCiphertext = EncryptMfaMetadata(metadata, svrKey, iv.Span),
        }, cancellationToken).ConfigureAwait(false);
        if (response.KeyConfirmed is { } confirmed)
            return ParseMfaKeyId(confirmed.KeyId);
        if (response.OneTimePasswordNotVerified is not null)
            throw new MfaException(MfaFailure.OneTimePasswordNotVerified);
        if (response.TooManyMfaKeys is not null)
            throw new MfaException(MfaFailure.TooManyMfaKeys);
        throw new InvalidDataException("Missing TOTP confirmation response.");
    }

    /// <summary>Starts a WebAuthn registration ceremony and returns the usable authenticator parameters.</summary>
    public async Task<WebAuthnCreateParameters> StartWebAuthnRegistrationAsync(CancellationToken cancellationToken = default)
    {
        var response = await StartWebAuthnRegistrationAsync(new Account.StartWebAuthnRegistrationRequest(), cancellationToken).ConfigureAwait(false);
        if (response.TooManyMfaKeys is not null)
            throw new MfaException(MfaFailure.TooManyMfaKeys);
        var parameters = response.Params ?? throw new InvalidDataException("Missing WebAuthn registration parameters.");
        int[] algorithms = parameters.AllowedAlgorithms.Where(value => value is >= int.MinValue and <= int.MaxValue)
            .Select(value => (int)value).ToArray();
        if (algorithms.Length == 0 && parameters.AllowedAlgorithms.Count != 0)
            throw new InvalidDataException("No usable WebAuthn algorithms.");
        return new WebAuthnCreateParameters(parameters.UserHandle, Array.AsReadOnly(algorithms),
            Array.AsReadOnly(parameters.ExcludeCredentialIds.ToArray()));
    }

    /// <summary>Registers a WebAuthn credential using the authenticator's original ceremony response.</summary>
    public Task<MfaKeyId> FinishWebAuthnRegistrationAsync(ReadOnlyMemory<byte> attestationObject, string collectedClientDataJson,
        MfaMetadata metadata, SvrKey svrKey, CancellationToken cancellationToken = default) =>
        FinishWebAuthnRegistrationAsync(attestationObject, collectedClientDataJson, metadata, svrKey,
            RandomNumberGenerator.GetBytes(16), cancellationToken);

    internal async Task<MfaKeyId> FinishWebAuthnRegistrationAsync(ReadOnlyMemory<byte> attestationObject, string collectedClientDataJson,
        MfaMetadata metadata, SvrKey svrKey, ReadOnlyMemory<byte> iv, CancellationToken cancellationToken)
    {
        var response = await FinishWebAuthnRegistrationAsync(new Account.FinishWebAuthnRegistrationRequest
        {
            AttestationObject = ByteString.CopyFrom(attestationObject.Span),
            CollectedClientDataJson = collectedClientDataJson,
            MetadataCiphertext = EncryptMfaMetadata(metadata, svrKey, iv.Span),
        }, cancellationToken).ConfigureAwait(false);
        if (response.KeyConfirmed is { } confirmed)
            return ParseMfaKeyId(confirmed.KeyId);
        if (response.KeyNotConfirmed is not null)
            throw new MfaException(MfaFailure.WebAuthnRegistrationUnsuccessful);
        if (response.TooManyMfaKeys is not null)
            throw new MfaException(MfaFailure.TooManyMfaKeys);
        throw new InvalidDataException("Missing WebAuthn registration response.");
    }

    /// <summary>Starts MFA verification and reports the available factors.</summary>
    public async Task<MfaVerificationParameters> StartMfaVerificationAsync(CancellationToken cancellationToken = default)
    {
        var response = await StartMfaVerificationAsync(new Account.StartMfaVerificationRequest(), cancellationToken).ConfigureAwait(false);
        var parameters = response.WebauthnAuthenticationParameters;
        if (parameters is null)
            return new MfaVerificationParameters(response.HasTotp, null);
        if (parameters.AllowedCredentialIds.Count == 0)
            throw new InvalidDataException("Missing allowed WebAuthn credential IDs.");
        return new MfaVerificationParameters(response.HasTotp, new WebAuthnAuthenticationParameters(parameters.Challenge,
            TimeSpan.FromSeconds(parameters.TimeoutSeconds), Array.AsReadOnly(parameters.AllowedCredentialIds.ToArray())));
    }

    /// <summary>Completes MFA verification using a TOTP code.</summary>
    public Task FinishMfaVerificationAsync(uint password, CancellationToken cancellationToken = default) =>
        FinishMfaVerificationCoreAsync(new Account.FinishMfaVerificationRequest { TotpPassword = password }, cancellationToken);

    /// <summary>Completes MFA verification using the authenticator's JSON response.</summary>
    public Task FinishMfaVerificationAsync(string authenticationResponseJson, CancellationToken cancellationToken = default) =>
        FinishMfaVerificationCoreAsync(new Account.FinishMfaVerificationRequest
        {
            WebauthnAuthenticationResponseJson = authenticationResponseJson,
        }, cancellationToken);

    /// <summary>Lists confirmed keys by ID and decrypts metadata independently for each key.</summary>
    public async Task<IReadOnlyList<ConfirmedMfaKey>> ListMfaKeysAsync(SvrKey svrKey, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(svrKey);
        var response = await ListMfaKeysAsync(new Account.ListMfaKeysRequest(), cancellationToken).ConfigureAwait(false);
        var keys = new List<ConfirmedMfaKey>(response.Keys.Count);
        foreach (var (value, entry) in response.Keys.OrderBy(pair => pair.Key))
        {
            MfaKeyId id = ParseMfaKeyId(value);
            var kind = entry.Type switch
            {
                GrpcMfaKeyType.Totp => MfaKeyKind.Totp,
                GrpcMfaKeyType.Webauthn => MfaKeyKind.WebAuthn,
                _ => MfaKeyKind.Unknown,
            };
            try
            {
                var metadata = new EncryptedMfaMetadata(entry.MetadataCiphertext.Span).Decrypt(svrKey);
                keys.Add(new ConfirmedMfaKey(id, kind, metadata, null));
            }
            catch (Exception error) when (error is CryptographicException or ArgumentException)
            {
                keys.Add(new ConfirmedMfaKey(id, kind, null, error));
            }
        }
        return keys.AsReadOnly();
    }

    /// <summary>Replaces the encrypted metadata for a confirmed MFA key.</summary>
    public Task SetMfaKeyMetadataAsync(MfaKeyId id, MfaMetadata metadata, SvrKey svrKey,
        CancellationToken cancellationToken = default) =>
        SetMfaKeyMetadataAsync(id, metadata, svrKey, RandomNumberGenerator.GetBytes(16), cancellationToken);

    internal async Task SetMfaKeyMetadataAsync(MfaKeyId id, MfaMetadata metadata, SvrKey svrKey,
        ReadOnlyMemory<byte> iv, CancellationToken cancellationToken)
    {
        var response = await SetMfaKeyMetadataAsync(new Account.SetMfaKeyMetadataRequest
        {
            KeyId = id.Value,
            MetadataCiphertext = EncryptMfaMetadata(metadata, svrKey, iv.Span),
        }, cancellationToken).ConfigureAwait(false);
        if (response.Success is not null)
            return;
        if (response.KeyNotFound is not null)
            throw new MfaException(MfaFailure.KeyNotFound);
        throw new InvalidDataException("Missing MFA metadata update response.");
    }

    /// <summary>Removes the specified confirmed MFA key. An already removed key is accepted.</summary>
    public Task RemoveMfaKeyAsync(MfaKeyId id, CancellationToken cancellationToken = default) =>
        RemoveMfaKeyAsync(new Account.RemoveMfaKeyRequest { KeyId = id.Value }, cancellationToken);

    private async Task FinishMfaVerificationCoreAsync(Account.FinishMfaVerificationRequest request, CancellationToken cancellationToken)
    {
        if (!(await FinishMfaVerificationAsync(request, cancellationToken).ConfigureAwait(false)).Success)
            throw new MfaException(MfaFailure.VerificationFailed);
    }

    private static MfaKeyId ParseMfaKeyId(uint value) => value <= 127
        ? new MfaKeyId(value) : throw new InvalidDataException("MFA key ID is out of range.");

    private static ByteString EncryptMfaMetadata(MfaMetadata metadata, SvrKey svrKey, ReadOnlySpan<byte> iv)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(svrKey);
        return ByteString.CopyFrom(metadata.Encrypt(svrKey, iv).Serialize());
    }
}
