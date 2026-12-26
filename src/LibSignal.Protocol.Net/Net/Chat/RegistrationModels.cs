// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/registration.rs and rust/net/chat/src/api/registration/session_id.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.ZkGroup;

namespace LibSignal.Net;

/// <summary>A registration session ID validated for use as one URL path segment.</summary>
public sealed record RegistrationSessionId
{
    /// <summary>Validates a server-issued session ID.</summary>
    public RegistrationSessionId(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        foreach (char character in value)
            if (!char.IsAsciiLetterOrDigit(character) && !"-_.~!$&,()*+,;=:@".Contains(character, StringComparison.Ordinal))
                throw new FormatException("Invalid registration session ID.");
        Value = value;
    }

    /// <summary>The unescaped session ID.</summary>
    public string Value { get; }

    /// <inheritdoc/>
    public override string ToString() => Value.Length <= 2 ? Value : $"{Value[..2]}[REDACTED {Value.Length - 2}]";
}

/// <summary>The current server state of a registration session.</summary>
/// <param name="Id">The session ID.</param>
/// <param name="AllowedToRequestCode">Whether the server allows a new code request.</param>
/// <param name="Verified">Whether the server has accepted a verification code.</param>
/// <param name="NextSms">Seconds before another SMS request is permitted.</param>
/// <param name="NextCall">Seconds before another voice request is permitted.</param>
/// <param name="NextVerificationAttempt">Seconds before submitting another code is permitted.</param>
/// <param name="RequestedInformation">Additional challenges requested by the service.</param>
public sealed record RegistrationSession(RegistrationSessionId Id, bool AllowedToRequestCode, bool Verified,
    uint? NextSms, uint? NextCall, uint? NextVerificationAttempt, IReadOnlyList<string> RequestedInformation);

/// <summary>A push notification token type used for registration challenges.</summary>
public enum RegistrationPushTokenType
{
    /// <summary>Apple Push Notification service.</summary>
    Apn,
    /// <summary>Firebase Cloud Messaging.</summary>
    Fcm,
}

/// <summary>A device push token.</summary>
/// <param name="Type">The push provider.</param>
/// <param name="Value">The provider-issued token.</param>
public sealed record RegistrationPushToken(RegistrationPushTokenType Type, string Value);

/// <summary>The transport used for the verification code.</summary>
public enum VerificationTransport
{
    /// <summary>SMS.</summary>
    Sms,
    /// <summary>Voice call.</summary>
    Voice,
}

/// <summary>A key and signature to install with a new account.</summary>
/// <param name="KeyId">The user's key ID.</param>
/// <param name="PublicKey">The serialized public key.</param>
/// <param name="Signature">The signature over the public key.</param>
public sealed record RegistrationPreKey(uint KeyId, ReadOnlyMemory<byte> PublicKey, ReadOnlyMemory<byte> Signature);

/// <summary>The identity and signed prekeys for one account identifier.</summary>
/// <param name="IdentityKey">The account's identity key.</param>
/// <param name="SignedPreKey">The signed elliptic curve prekey.</param>
/// <param name="LastResortPreKey">The signed last-resort post-quantum prekey.</param>
public sealed record RegistrationKeys(PublicKey IdentityKey, RegistrationPreKey SignedPreKey, RegistrationPreKey LastResortPreKey);

/// <summary>The registration ID and keys for a phone number identity.</summary>
/// <param name="RegistrationId">The PNI registration ID.</param>
/// <param name="Keys">The identity and signed prekeys for the PNI.</param>
public sealed record RegistrationPhoneIdentity(ushort RegistrationId, RegistrationKeys Keys)
{
    internal static RegistrationPhoneIdentity GenerateTemporary(RandomNumberGenerator random)
    {
        var identity = KeyPair.Generate(random);
        var signed = Sign(KeyPair.Generate(random).PublicKey.Serialize());
        var lastResort = Sign(KemKeyPair.Generate(KemKeyType.Kyber1024, random).PublicKey.Serialize());
        ushort registrationId = (ushort)(1 + SampleId(16_380));
        return new RegistrationPhoneIdentity(registrationId, new RegistrationKeys(identity.PublicKey, signed, lastResort));

        RegistrationPreKey Sign(byte[] publicKey)
        {
            byte[] signature = identity.CalculateSignature(publicKey, random);
            return new RegistrationPreKey(SampleId(0xff_ffff), publicKey, signature);
        }

        uint SampleId(uint upperExclusive)
        {
            uint cutoff = uint.MaxValue - uint.MaxValue % upperExclusive;
            Span<byte> bytes = stackalloc byte[sizeof(uint)];
            uint value;
            do
            {
                random.GetBytes(bytes);
                value = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
            }
            while (value >= cutoff);
            return value % upperExclusive;
        }
    }
}

/// <summary>The account attributes installed when registering.</summary>
public sealed class RegistrationAccountAttributes
{
    /// <summary>Creates account attributes with the registration ID and unidentified access key.</summary>
    public RegistrationAccountAttributes(ushort registrationId, ReadOnlyMemory<byte> unidentifiedAccessKey)
    {
        if (unidentifiedAccessKey.Length != 16)
            throw new ArgumentException("Expected a 16-byte unidentified access key.", nameof(unidentifiedAccessKey));
        RegistrationId = registrationId;
        UnidentifiedAccessKey = unidentifiedAccessKey;
    }

    /// <summary>The registration ID for the ACI.</summary>
    public ushort RegistrationId { get; }
    /// <summary>The access key derived from the profile key.</summary>
    public ReadOnlyMemory<byte> UnidentifiedAccessKey { get; }
    /// <summary>The optional registration recovery password.</summary>
    public ReadOnlyMemory<byte> RecoveryPassword { get; init; }
    /// <summary>The optional serialized and encrypted device name.</summary>
    public ReadOnlyMemory<byte>? Name { get; init; }
    /// <summary>The optional registration lock.</summary>
    public string? RegistrationLock { get; init; }
    /// <summary>Whether to accept all unopened sender envelopes.</summary>
    public bool UnrestrictedUnidentifiedAccess { get; init; }
    /// <summary>Whether others can discover this account by its phone number.</summary>
    public bool DiscoverableByPhoneNumber { get; init; }
    /// <summary>The names of capabilities supported by the device.</summary>
    public IReadOnlyCollection<string> Capabilities { get; init; } = Array.Empty<string>();
}

/// <summary>The verification method used when creating or recovering an account.</summary>
public sealed class AccountRegistrationMethod
{
    private AccountRegistrationMethod(string username, string field, object? value,
        bool requiresRecoveryPassword = false, bool needsTemporaryPni = false)
    {
        Username = username;
        Field = field;
        Value = value;
        RequiresRecoveryPassword = requiresRecoveryPassword;
        NeedsTemporaryPni = needsTemporaryPni;
    }

    internal string Username { get; }
    internal string Field { get; }
    internal object? Value { get; }
    internal bool RequiresRecoveryPassword { get; }
    internal bool NeedsTemporaryPni { get; }

    /// <summary>Registers a phone number verified by a registration session.</summary>
    public static AccountRegistrationMethod FromSession(E164 number, RegistrationSessionId session)
    {
        ArgumentNullException.ThrowIfNull(number);
        ArgumentNullException.ThrowIfNull(session);
        return new AccountRegistrationMethod(number.ToString(), "sessionId", session.Value);
    }

    /// <summary>Recovers an account using its phone number and registration recovery password.</summary>
    public static AccountRegistrationMethod RecoverPhoneNumber(E164 number)
    {
        ArgumentNullException.ThrowIfNull(number);
        return new AccountRegistrationMethod(number.ToString(), "recoveryPassword", null);
    }

    /// <summary>Recovers an account using its ACI and registration recovery password.</summary>
    public static AccountRegistrationMethod RecoverAccount(Aci aci) =>
        new(aci.ToString(), "recoveryPassword", null, requiresRecoveryPassword: true, needsTemporaryPni: true);

    /// <summary>Registers without a phone number by redeeming a receipt credential.</summary>
    public static AccountRegistrationMethod RedeemReceipt(ReceiptCredentialPresentation presentation)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        return new AccountRegistrationMethod("__no_number__", "receiptCredentialPresentation", presentation.Serialize(),
            requiresRecoveryPassword: true);
    }
}

/// <summary>Account attributes returned by the registration endpoint.</summary>
public sealed class RegistrationAccount
{
    /// <summary>The account identifier assigned by the service.</summary>
    [JsonPropertyName("uuid"), JsonRequired]
    public Guid Aci { get; init; }
    /// <summary>The optional phone number.</summary>
    public string? Number { get; init; }
    /// <summary>The optional phone number identifier.</summary>
    public Guid? Pni { get; init; }
    /// <summary>The optional registered username hash.</summary>
    public byte[]? UsernameHash { get; init; }
    /// <summary>The optional registered username link handle.</summary>
    public Guid? UsernameLinkHandle { get; init; }
    /// <summary>Whether a device on the account supports storage.</summary>
    public bool StorageCapable { get; init; }
    /// <summary>Whether an existing account was registered again.</summary>
    public bool Reregistration { get; init; }
    /// <summary>The optional salt used to derive PNI credentials.</summary>
    public byte[]? AuthCredentialSalt { get; init; }
    /// <summary>The account's active badge and backup entitlements.</summary>
    public RegistrationEntitlements Entitlements { get; init; } = new();
}

/// <summary>The entitlements returned after registration.</summary>
public sealed class RegistrationEntitlements
{
    /// <summary>The account's current badges.</summary>
    public IReadOnlyList<RegistrationBadge> Badges { get; init; } = Array.Empty<RegistrationBadge>();
    /// <summary>The account's active backup entitlement.</summary>
    public RegistrationBackupEntitlement? Backup { get; init; }
}

/// <summary>A registration badge and expiration.</summary>
/// <param name="Id">The badge identifier.</param>
/// <param name="Visible">Whether the badge is visible.</param>
/// <param name="ExpirationSeconds">The badge expiration in Unix epoch seconds.</param>
public sealed record RegistrationBadge(string Id, bool Visible, ulong ExpirationSeconds);

/// <summary>A backup entitlement returned after registration.</summary>
/// <param name="BackupLevel">The account's backup level.</param>
/// <param name="ExpirationSeconds">The entitlement expiration in Unix epoch seconds.</param>
public sealed record RegistrationBackupEntitlement(ulong BackupLevel, ulong ExpirationSeconds);

/// <summary>The status of a candidate SVR2 credential.</summary>
public enum Svr2CredentialMatch
{
    /// <summary>The credential matches the account.</summary>
    Match,
    /// <summary>The credential is valid for a different account.</summary>
    NoMatch,
    /// <summary>The service could not validate the credential.</summary>
    Invalid,
}
