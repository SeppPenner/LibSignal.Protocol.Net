// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/{remote_configuration,payments,subscriptions}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Protocol;
using Common = LibSignal.Net.Grpc.Common;
using Payments = LibSignal.Net.Grpc.Payments;
using Purchase = LibSignal.Net.Grpc.Purchase;
using Remote = LibSignal.Net.Grpc.RemoteConfiguration;

namespace LibSignal.Net;

/// <summary>A service configuration snapshot with an entity tag.</summary>
/// <typeparam name="TValue">The configuration entry type.</typeparam>
/// <param name="Entries">Entries indexed by their configured key.</param>
/// <param name="ETag">The entity tag to use on the next request.</param>
public sealed record TaggedConfiguration<TValue>(IReadOnlyDictionary<string, TValue> Entries, ByteString ETag);

/// <summary>The conversion rates for one base currency.</summary>
/// <param name="Base">The ISO code of the base currency.</param>
/// <param name="Conversions">Exchange rates as decimal strings indexed by target ISO code.</param>
public sealed record CurrencyRates(string Base, IReadOnlyDictionary<string, string> Conversions);

/// <summary>A timestamped set of currency conversion rates.</summary>
/// <param name="Timestamp">The time the conversion rates were last updated.</param>
/// <param name="Currencies">The current rates per base currency, in service order.</param>
public sealed record CurrencyConversions(Timestamp Timestamp, IReadOnlyList<CurrencyRates> Currencies);

/// <summary>The configured prices and payment methods for a currency.</summary>
/// <param name="Minimum">The minimum one-time donation in the currency's minor unit.</param>
/// <param name="OneTimeDonationAmounts">Suggested amounts indexed by one-time donation level.</param>
/// <param name="SubscriptionAmounts">Prices indexed by donation subscription level.</param>
/// <param name="BackupSubscriptionAmounts">Prices indexed by backup subscription level.</param>
/// <param name="SupportedPaymentMethods">The supported methods known to this client.</param>
public sealed record PurchaseCurrencyConfiguration(ulong Minimum,
    IReadOnlyDictionary<ulong, IReadOnlyList<ulong>> OneTimeDonationAmounts,
    IReadOnlyDictionary<ulong, ulong> SubscriptionAmounts, IReadOnlyDictionary<ulong, ulong> BackupSubscriptionAmounts,
    IReadOnlyList<Purchase.PaymentMethod> SupportedPaymentMethods);

/// <summary>The badge awarded at a donation level.</summary>
/// <param name="BadgeId">The identifier in the badge catalog.</param>
/// <param name="BadgeDuration">The badge's validity period when the badge has a fixed duration.</param>
public sealed record PurchaseBadgeConfiguration(string BadgeId, TimeSpan? BadgeDuration);

/// <summary>Configuration for subscriptions, one-time donations and Signal Login purchases.</summary>
/// <param name="Currencies">Prices and payment methods grouped by currency.</param>
/// <param name="BadgeLevels">Badges awarded for each configured receipt level.</param>
/// <param name="Backup">The backup subscription levels and free-tier retention.</param>
/// <param name="SepaMaximumEuros">The maximum one-time SEPA donation in EUR minor units.</param>
/// <param name="Login">The configured identifiers for Signal Login products.</param>
public sealed record PurchaseProductConfiguration(IReadOnlyDictionary<string, PurchaseCurrencyConfiguration> Currencies,
    IReadOnlyDictionary<ulong, PurchaseBadgeConfiguration> BadgeLevels, Purchase.BackupConfiguration Backup,
    ulong SepaMaximumEuros, Purchase.LoginConfiguration Login);

public sealed partial class SignalGrpcClient
{
    /// <summary>Fetches the configured badges, or returns null when the entity tag matches.</summary>
    public async Task<TaggedConfiguration<Common.Badge>?> GetBadgesAsync(ReadOnlyMemory<byte> etag = default,
        CancellationToken cancellationToken = default)
    {
        var response = await GetBadgesAsync(new Remote.GetBadgesRequest { Etag = ByteString.CopyFrom(etag.Span) },
            cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            Remote.GetBadgesResponse.ResponseOneofCase.EtagMatched => null,
            Remote.GetBadgesResponse.ResponseOneofCase.TaggedBadges when response.TaggedBadges.Badges is { } badges =>
                new TaggedConfiguration<Common.Badge>(new ReadOnlyDictionary<string, Common.Badge>(badges.Badges_), response.TaggedBadges.Etag),
            Remote.GetBadgesResponse.ResponseOneofCase.TaggedBadges => throw new InvalidDataException("Missing badges."),
            _ => throw new InvalidDataException("Missing badge catalog response."),
        };
    }

    /// <summary>Fetches the current remote configuration, or returns null when the entity tag matches.</summary>
    public async Task<TaggedConfiguration<string>?> GetRemoteConfigurationAsync(ReadOnlyMemory<byte> etag = default,
        CancellationToken cancellationToken = default)
    {
        var response = await GetRemoteConfigurationAsync(new Remote.GetConfigurationRequest { Etag = ByteString.CopyFrom(etag.Span) },
            cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            Remote.GetConfigurationResponse.ResponseOneofCase.EtagMatched => null,
            Remote.GetConfigurationResponse.ResponseOneofCase.TaggedConfiguration when response.TaggedConfiguration.Configuration is { } config =>
                new TaggedConfiguration<string>(new ReadOnlyDictionary<string, string>(config.Configuration_), response.TaggedConfiguration.Etag),
            Remote.GetConfigurationResponse.ResponseOneofCase.TaggedConfiguration => throw new InvalidDataException("Missing configuration."),
            _ => throw new InvalidDataException("Missing remote configuration response."),
        };
    }

    /// <summary>Fetches the timestamp and decimal exchange rates published by the payments service.</summary>
    public async Task<CurrencyConversions> GetCurrencyConversionsAsync(CancellationToken cancellationToken = default)
    {
        var response = await GetCurrencyConversionsAsync(new Payments.GetCurrencyConversionsRequest(), cancellationToken).ConfigureAwait(false);
        return new CurrencyConversions(new Timestamp(response.Timestamp), Array.AsReadOnly(response.Currencies.Select(currency =>
            new CurrencyRates(currency.Base, new ReadOnlyDictionary<string, string>(currency.Conversions))).ToArray()));
    }

    /// <summary>Fetches purchase configuration, preserving amounts and skipping unknown payment methods.</summary>
    public async Task<PurchaseProductConfiguration> GetPurchaseProductConfigurationAsync(CancellationToken cancellationToken = default)
    {
        var response = await GetPurchaseProductConfigurationAsync(new Purchase.GetConfigurationRequest(),
            cancellationToken).ConfigureAwait(false);
        var currencies = new ReadOnlyDictionary<string, PurchaseCurrencyConfiguration>(response.Currencies.ToDictionary(
            pair => pair.Key, pair => ConvertCurrency(pair.Value), StringComparer.Ordinal));
        var badges = new ReadOnlyDictionary<ulong, PurchaseBadgeConfiguration>(response.BadgeLevels.ToDictionary(
            pair => pair.Key, pair => ConvertBadge(pair.Value)));
        return new PurchaseProductConfiguration(currencies, badges,
            response.Backup ?? throw new InvalidDataException("Missing backup configuration."),
            response.SepaMaximumEuros, response.Login ?? throw new InvalidDataException("Missing Login configuration."));
    }

    private static PurchaseCurrencyConfiguration ConvertCurrency(Purchase.CurrencyConfiguration currency) => new(currency.Minimum,
        new ReadOnlyDictionary<ulong, IReadOnlyList<ulong>>(currency.OneTime.ToDictionary(pair => pair.Key,
            pair => (IReadOnlyList<ulong>)Array.AsReadOnly(pair.Value.Amounts.ToArray()))),
        new ReadOnlyDictionary<ulong, ulong>(currency.Subscription), new ReadOnlyDictionary<ulong, ulong>(currency.BackupSubscription),
        Array.AsReadOnly(currency.SupportedPaymentMethods.Where(method => method != Purchase.PaymentMethod.Unknown &&
            Enum.IsDefined(method)).ToArray()));

    private static PurchaseBadgeConfiguration ConvertBadge(Purchase.LevelConfiguration badge)
    {
        if (badge.HasBadgeDurationSeconds && badge.BadgeDurationSeconds == 0)
            throw new InvalidDataException("Badge duration was present but zero.");
        return new PurchaseBadgeConfiguration(badge.BadgeId,
            badge.HasBadgeDurationSeconds ? TimeSpan.FromSeconds(badge.BadgeDurationSeconds) : null);
    }
}
