// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/PaymentsApi.kt and
// lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/donations/DonationsApi.kt,
// RedeemDonationReceiptRequest.kt and api/payments/CurrencyConversions.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.ZkGroup;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Payments;

/// <summary>The currency conversions reported by the Signal payments service.</summary>
/// <param name="Currencies">The service's currency conversion descriptors.</param>
/// <param name="Timestamp">The time associated with those conversions.</param>
public sealed record CurrencyConversionResponse(IReadOnlyList<CurrencyConversion>? Currencies, long Timestamp);

/// <summary>Conversion rates for a base currency.</summary>
/// <param name="Base">The base currency code.</param>
/// <param name="Conversions">Conversion rates keyed by destination currency code.</param>
public sealed record CurrencyConversion(string Base, IReadOnlyDictionary<string, double> Conversions);

/// <summary>Fetches payments credentials and currency conversions.</summary>
public sealed class PaymentsApi(SignalWebSocket authenticated)
{
    /// <summary>Fetches the temporary authorization credentials for the payments service.</summary>
    public Task<EnclaveAuth> GetAuthorizationAsync(CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<EnclaveAuth>(HttpMethod.Get, "/v1/payments/auth", cancellationToken: cancellationToken);

    /// <summary>Fetches the latest conversion table.</summary>
    public Task<CurrencyConversionResponse> GetConversionsAsync(CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<CurrencyConversionResponse>(HttpMethod.Get, "/v1/payments/conversions",
            cancellationToken: cancellationToken);
}

/// <summary>Exchanges donation permits and redeems issued receipts.</summary>
public sealed partial class DonationsApi
{
    private readonly SignalWebSocket authenticated;
    private readonly SignalWebSocket? unauthenticated;

    /// <summary>Creates a client for account-authenticated donation permit and redemption requests.</summary>
    public DonationsApi(SignalWebSocket authenticated) => this.authenticated = authenticated;

    /// <summary>Creates a client for authenticated donation requests and anonymous payment and subscription requests.</summary>
    public DonationsApi(SignalWebSocket authenticated, SignalWebSocket unauthenticated) : this(authenticated)
    {
        ArgumentNullException.ThrowIfNull(unauthenticated);
        if (unauthenticated.IsIdentified)
            throw new ArgumentException("Payment and subscription requests require an unauthenticated socket.", nameof(unauthenticated));
        this.unauthenticated = unauthenticated;
    }

    /// <summary>Redeems a donation receipt and selects the issued badge's visibility.</summary>
    public Task RedeemReceiptAsync(ReceiptCredentialPresentation presentation, bool visible, bool primary,
        CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Post, "/v1/donation/redeem-receipt", new
        {
            receiptCredentialPresentation = Convert.ToBase64String(presentation.Serialize()),
            visible,
            primary
        }, cancellationToken);

    /// <summary>Exchanges a serialized blinded permit request for the issuing server's response.</summary>
    public async Task<byte[]> CreatePermitsAsync(ReadOnlyMemory<byte> permitRequest, CancellationToken cancellationToken = default)
    {
        var response = await authenticated.RequestJsonAsync<PermitResponse>(HttpMethod.Post, "/v1/donation/permit",
            new { permitRequest = Convert.ToBase64String(permitRequest.Span) }, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return ServiceResponseMapper.DecodeBase64(response.Encoded);
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("The response did not contain an encoded donation permit.", error);
        }
    }

    private sealed record PermitResponse([property: JsonPropertyName("permitResponse")] string? Encoded);
}
