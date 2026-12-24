// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/subscriptions/{ActiveSubscription,
// SubscriberId,StripeClientSecret,PayPalCreatePaymentIntentResponse,PayPalConfirmPaymentIntentResponse,
// PayPalCreatePaymentMethodResponse}, api/profiles/SignalServiceProfile.kt, internal/push/{BankMandate,
// SubscriptionsConfiguration,DonationProcessor}, and internal/push/exceptions/InAppPayment{Processor,ReceiptCredential}Error.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using LibSignal.Net;

namespace LibSignal.Service.Payments;

/// <summary>A 32-byte identifier and bearer secret for a donation subscriber.</summary>
public sealed class SubscriberId : IEquatable<SubscriberId>
{
    private readonly byte[] bytes;

    /// <summary>Copies a 32-byte subscriber identifier.</summary>
    public SubscriberId(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != 32)
            throw new ArgumentException("Expected a 32-byte subscriber identifier.", nameof(bytes));
        this.bytes = bytes.ToArray();
    }

    /// <summary>Creates a random subscriber identifier.</summary>
    public static SubscriberId Generate() => new(RandomNumberGenerator.GetBytes(32));

    /// <summary>Restores a subscriber identifier from its persisted base64 representation.</summary>
    public static SubscriberId Parse(string serialized)
    {
        ArgumentNullException.ThrowIfNull(serialized);
        return new SubscriberId(ServiceResponseMapper.DecodeBase64(serialized.Replace('-', '+').Replace('_', '/')));
    }

    /// <summary>Encodes the identifier in padded, URL-safe base64.</summary>
    public string Serialize() => Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_');

    /// <summary>Returns a copy of the subscriber identifier for encrypted storage.</summary>
    public byte[] ToByteArray() => (byte[])bytes.Clone();

    /// <inheritdoc/>
    public bool Equals(SubscriberId? other) => other is not null && CryptographicOperations.FixedTimeEquals(bytes, other.bytes);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is SubscriberId other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(bytes);
        return hash.ToHashCode();
    }

    internal string Path => "/v1/subscription/" + Serialize();
}

/// <summary>The processor handling a one-time donation.</summary>
public enum DonationProcessor
{
    /// <summary>Stripe processes the payment.</summary>
    Stripe,
    /// <summary>Braintree processes the PayPal payment.</summary>
    PayPal
}

/// <summary>The localized terms of a bank transfer.</summary>
/// <param name="Mandate">The mandate text.</param>
public sealed record BankMandate(string Mandate);

/// <summary>A client secret for a Stripe intent or payment method.</summary>
/// <param name="ClientSecret">The Stripe client secret.</param>
public sealed record StripeClientSecret(string ClientSecret)
{
    /// <summary>The Stripe intent identifier embedded in the secret.</summary>
    public string Id
    {
        get
        {
            int index = ClientSecret.IndexOf("_secret", StringComparison.Ordinal);
            return index < 0 ? ClientSecret : ClientSecret[..index];
        }
    }
}

/// <summary>An initiated PayPal payment.</summary>
/// <param name="ApprovalUrl">The URL where the payer approves the payment.</param>
/// <param name="PaymentId">The payment identifier.</param>
public sealed record PayPalCreatePaymentIntentResponse(string ApprovalUrl, string PaymentId);

/// <summary>A confirmed PayPal payment.</summary>
/// <param name="PaymentId">The payment identifier used to request the receipt.</param>
public sealed record PayPalConfirmPaymentIntentResponse(string PaymentId);

/// <summary>An initiated PayPal recurring payment method.</summary>
/// <param name="ApprovalUrl">The URL where the payer approves the payment method.</param>
/// <param name="Token">The PayPal approval token.</param>
public sealed record PayPalCreatePaymentMethodResponse(string ApprovalUrl, string Token);

/// <summary>The subscription and most recent charge failure, if any.</summary>
/// <param name="Subscription">The current subscription.</param>
/// <param name="ChargeFailure">The most recent failed charge.</param>
public sealed record ActiveSubscription(Subscription? Subscription = null, PaymentChargeFailure? ChargeFailure = null)
{
    /// <summary>Whether the current subscription is active.</summary>
    [JsonIgnore]
    public bool IsActive => Subscription?.Active == true;

    /// <summary>Whether the latest SEPA debit payment is pending.</summary>
    [JsonIgnore]
    public bool IsPendingBankTransfer => Subscription is { PaymentMethod: "SEPA_DEBIT", PaymentPending: true };

    /// <summary>Whether a subscription is awaiting activation or payment.</summary>
    [JsonIgnore]
    public bool IsInProgress => Subscription is not null && !IsActive && (!IsFailedPayment || IsPastDue) && !IsCanceled;

    /// <summary>Whether the latest invoice was unpaid or failed and is past due.</summary>
    [JsonIgnore]
    public bool IsPastDue => Subscription?.Status == "past_due";

    /// <summary>Whether the service reported a failed charge or the inactive subscription has a failure status.</summary>
    [JsonIgnore]
    public bool IsFailedPayment => ChargeFailure is not null ||
        (!IsActive && Subscription?.Status is "incomplete_expired" or "past_due" or "unpaid");

    /// <summary>Whether the subscription was canceled.</summary>
    [JsonIgnore]
    public bool IsCanceled => Subscription?.Status == "canceled";

    /// <summary>Whether automatic renewal is disabled or there is no subscription.</summary>
    [JsonIgnore]
    public bool WillCancelAtPeriodEnd => Subscription?.CancelAtPeriodEnd ?? true;
}

/// <summary>The service's current state for a subscription.</summary>
/// <param name="Level">The assigned subscription level.</param>
/// <param name="Currency">The billing currency.</param>
/// <param name="Amount">The subscription price.</param>
/// <param name="EndOfCurrentPeriod">The current billing period end in Unix seconds.</param>
/// <param name="Active">Whether the subscription is active.</param>
/// <param name="BillingCycleAnchor">The billing cycle anchor in Unix seconds.</param>
/// <param name="CancelAtPeriodEnd">Whether the subscription ends after this billing period.</param>
/// <param name="Status">The service status code.</param>
/// <param name="Processor">The payment processor code.</param>
/// <param name="PaymentMethod">The payment method code.</param>
/// <param name="PaymentPending">Whether the latest invoice remains pending.</param>
public sealed record Subscription(int Level = 0, string Currency = "", decimal Amount = 0,
    [property: JsonConverter(typeof(BillingTimestampConverter))] long EndOfCurrentPeriod = 0, bool Active = false,
    [property: JsonConverter(typeof(BillingTimestampConverter))] long BillingCycleAnchor = 0, bool CancelAtPeriodEnd = false,
    string Status = "", string? Processor = null, string? PaymentMethod = null, bool PaymentPending = false)
{
    /// <summary>The known payment processor, with Stripe as the service fallback.</summary>
    [JsonIgnore]
    public string EffectiveProcessor => Processor is "BRAINTREE" or "GOOGLE_PLAY_BILLING" ? Processor : "STRIPE";

    /// <summary>The known payment method, with UNKNOWN as the service fallback.</summary>
    [JsonIgnore]
    public string EffectivePaymentMethod =>
        PaymentMethod is "CARD" or "PAYPAL" or "SEPA_DEBIT" or "IDEAL" or "GOOGLE_PLAY_BILLING" or "APPLE_APP_STORE"
            ? PaymentMethod
            : "UNKNOWN";
}

internal sealed class BillingTimestampConverter : JsonConverter<long>
{
    /// <inheritdoc/>
    public override long Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetDecimal(out decimal value) &&
            value == decimal.Truncate(value) && value is >= long.MinValue and <= long.MaxValue)
            return (long)value;
        throw new JsonException("Expected an integral Unix timestamp in seconds.");
    }

    /// <inheritdoc/>
    public override void Write(Utf8JsonWriter writer, long value, JsonSerializerOptions options) =>
        writer.WriteNumberValue(value);
}

/// <summary>Details supplied for a failed payment charge.</summary>
/// <param name="Code">The processor error code.</param>
/// <param name="Message">The failure message.</param>
/// <param name="OutcomeNetworkStatus">The outcome status from the payment network.</param>
/// <param name="OutcomeNetworkReason">The reason from the payment network.</param>
/// <param name="OutcomeType">The category of payment outcome.</param>
public sealed record PaymentChargeFailure(string? Code = null, string? Message = null, string? OutcomeNetworkStatus = null, string? OutcomeNetworkReason = null, string? OutcomeType = null);

/// <summary>A donation level.</summary>
/// <param name="Badge">The badge granted for reaching the level.</param>
public sealed record SubscriptionLevelConfiguration(DonationBadge? Badge = null);

/// <summary>A badge granted for a donation.</summary>
/// <param name="Id">The badge identifier.</param>
/// <param name="Category">The badge category.</param>
/// <param name="Name">The localized name.</param>
/// <param name="Description">The localized description.</param>
/// <param name="Sprites6">The paths of the badge sprites.</param>
/// <param name="Expiration">The badge expiration, when supplied.</param>
/// <param name="Visible">Whether the badge is visible.</param>
/// <param name="Duration">The badge validity in seconds.</param>
public sealed record DonationBadge(string Id = "", string Category = "", string Name = "", string Description = "", IReadOnlyList<string>? Sprites6 = null, decimal? Expiration = null, bool Visible = false, long Duration = 0);

/// <summary>A backup subscription level.</summary>
/// <param name="StorageAllowanceBytes">The storage quota.</param>
/// <param name="PlayProductId">The Google Play product identifier.</param>
/// <param name="MediaTtlDays">The media retention in days.</param>
public sealed record BackupLevelConfiguration(long StorageAllowanceBytes = 0, string PlayProductId = "", long MediaTtlDays = 0);

/// <summary>Donation and backup subscription configuration returned by the service.</summary>
public sealed class SubscriptionsConfiguration
{
    /// <summary>Pricing and supported methods by currency code.</summary>
    public IReadOnlyDictionary<string, SubscriptionCurrencyConfiguration> Currencies { get; init; } =
        new Dictionary<string, SubscriptionCurrencyConfiguration>();

    /// <summary>Badges by donation level.</summary>
    public IReadOnlyDictionary<int, SubscriptionLevelConfiguration> Levels { get; init; } =
        new Dictionary<int, SubscriptionLevelConfiguration>();

    /// <summary>The maximum number of euros that can be paid by SEPA debit.</summary>
    public decimal? SepaMaximumEuros { get; init; }

    /// <summary>The backup subscription configuration.</summary>
    public BackupSubscriptionConfiguration Backup { get; init; } = new();
}

/// <summary>Prices and payment methods available in a particular currency.</summary>
public sealed class SubscriptionCurrencyConfiguration
{
    /// <summary>The minimum allowed payment.</summary>
    public decimal Minimum { get; init; }

    /// <summary>One-time payment amounts by donation level.</summary>
    public IReadOnlyDictionary<int, IReadOnlyList<decimal>> OneTime { get; init; } =
        new Dictionary<int, IReadOnlyList<decimal>>();

    /// <summary>Monthly payment amount by donation level.</summary>
    public IReadOnlyDictionary<int, decimal> Subscription { get; init; } = new Dictionary<int, decimal>();

    /// <summary>Backup subscription amounts by backup level.</summary>
    public IReadOnlyDictionary<int, decimal> BackupSubscription { get; init; } = new Dictionary<int, decimal>();

    /// <summary>The payment method codes available for this currency.</summary>
    public IReadOnlyList<string> SupportedPaymentMethods { get; init; } = [];
}

/// <summary>The backup subscription levels and free-tier retention.</summary>
public sealed class BackupSubscriptionConfiguration
{
    /// <summary>The configuration by backup level.</summary>
    public IReadOnlyDictionary<int, BackupLevelConfiguration> Levels { get; init; } =
        new Dictionary<int, BackupLevelConfiguration>();

    /// <summary>The media retention time for the free tier in days.</summary>
    public int FreeTierMediaDays { get; init; }
}

/// <summary>The payment processor rejected the payment confirmation or subscription update with HTTP 440.</summary>
public sealed class InAppPaymentProcessorException : ServiceStatusException
{
    internal InAppPaymentProcessorException(ChatResponse response, string processor, PaymentChargeFailure chargeFailure)
        : base(response) => (Processor, ChargeFailure) = (processor, chargeFailure);

    /// <summary>The code of the processor that attempted the charge.</summary>
    public string Processor { get; }

    /// <summary>Details of the failed charge.</summary>
    public PaymentChargeFailure ChargeFailure { get; }
}

/// <summary>The service rejected the receipt credential request with HTTP 402 because payment failed.</summary>
public sealed class InAppPaymentReceiptCredentialException : ServiceStatusException
{
    internal InAppPaymentReceiptCredentialException(ChatResponse response, PaymentChargeFailure chargeFailure)
        : base(response) => ChargeFailure = chargeFailure;

    /// <summary>Details of the failed charge.</summary>
    public PaymentChargeFailure ChargeFailure { get; }
}
