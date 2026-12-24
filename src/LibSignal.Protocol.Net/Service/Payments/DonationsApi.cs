// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/donations/DonationsApi.kt,
// the request and response models in api/donations, and api/subscriptions/SubscriberId.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.ZkGroup;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Payments;

public sealed partial class DonationsApi
{
    /// <summary>Gets the donation levels and payment configuration localized to the selected culture.</summary>
    public Task<SubscriptionsConfiguration> GetDonationsConfigurationAsync(CultureInfo culture,
        CancellationToken cancellationToken = default) =>
        ReadAsync<SubscriptionsConfiguration>(HttpMethod.Get, "/v1/subscription/configuration", null,
            LanguageHeaders(culture), cancellationToken);

    /// <summary>Gets the localized mandate for a bank transfer method such as SEPA_DEBIT.</summary>
    public Task<BankMandate> GetBankMandateAsync(CultureInfo culture, string bankTransferType,
        CancellationToken cancellationToken = default) =>
        ReadAsync<BankMandate>(HttpMethod.Get, "/v1/subscription/bank_mandate/" + Encode(bankTransferType), null,
            LanguageHeaders(culture), cancellationToken);

    /// <summary>Gets the subscription associated with the subscriber identifier.</summary>
    public Task<ActiveSubscription> GetSubscriptionAsync(SubscriberId subscriberId, CancellationToken cancellationToken = default) =>
        ReadAsync<ActiveSubscription>(HttpMethod.Get, subscriberId.Path, null, null, cancellationToken);

    /// <summary>Refreshes the access time of an existing subscriber.</summary>
    public Task PutSubscriptionAsync(SubscriberId subscriberId, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Put, subscriberId.Path, "", null, cancellationToken);

    /// <summary>Creates a subscriber using a single-use donation permit.</summary>
    public Task CreateSubscriberAsync(SubscriberId subscriberId, string donationPermit, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Put, subscriberId.Path, "", PermitHeaders(donationPermit), cancellationToken);

    /// <summary>Deletes a subscription.</summary>
    public Task DeleteSubscriptionAsync(SubscriberId subscriberId, CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Delete, subscriberId.Path, null, null, cancellationToken);

    /// <summary>Changes the level and currency for an existing subscription.</summary>
    public Task UpdateSubscriptionLevelAsync(SubscriberId subscriberId, string level, string currencyCode, string idempotencyKey,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Put, $"{subscriberId.Path}/level/{Encode(level)}/{Encode(currencyCode)}/{Encode(idempotencyKey)}",
            "", null, cancellationToken);

    /// <summary>Creates a one-time Stripe payment intent with the amount in minor currency units.</summary>
    public Task<StripeClientSecret> CreateStripeOneTimePaymentIntentAsync(string currencyCode, string paymentMethod, long amount,
        long level, string donationPermit, CancellationToken cancellationToken = default) =>
        ReadAsync<StripeClientSecret>(HttpMethod.Post, "/v1/subscription/boost/create",
            new { amount, currency = currencyCode, level, paymentMethod }, PermitHeaders(donationPermit), cancellationToken);

    /// <summary>Creates a Stripe payment method of the requested type for a subscription.</summary>
    public Task<StripeClientSecret> CreateStripeSubscriptionPaymentMethodAsync(SubscriberId subscriberId, string type,
        string donationPermit, CancellationToken cancellationToken = default) =>
        ReadAsync<StripeClientSecret>(HttpMethod.Post, $"{subscriberId.Path}/create_payment_method?type={Encode(type)}",
            "", PermitHeaders(donationPermit), cancellationToken);

    /// <summary>Creates a one-time PayPal intent and returns its approval URL and payment identifier.</summary>
    public Task<PayPalCreatePaymentIntentResponse> CreatePayPalOneTimePaymentIntentAsync(CultureInfo culture, string currencyCode,
        long amount, long level, string returnUrl, string cancelUrl, CancellationToken cancellationToken = default) =>
        ReadAsync<PayPalCreatePaymentIntentResponse>(HttpMethod.Post, "/v1/subscription/boost/paypal/create",
            new { amount, currency = currencyCode, level, returnUrl, cancelUrl }, LanguageHeaders(culture), cancellationToken);

    /// <summary>Confirms a one-time PayPal payment with the approval parameters.</summary>
    public Task<PayPalConfirmPaymentIntentResponse> ConfirmPayPalOneTimePaymentIntentAsync(string currency, string amount,
        long level, string payerId, string paymentId, string paymentToken, CancellationToken cancellationToken = default) =>
        ReadAsync<PayPalConfirmPaymentIntentResponse>(HttpMethod.Post, "/v1/subscription/boost/paypal/confirm",
            new { amount, currency, level, payerId, paymentId, paymentToken }, null, cancellationToken);

    /// <summary>Creates a recurring PayPal payment method for a subscription.</summary>
    public Task<PayPalCreatePaymentMethodResponse> CreatePayPalPaymentMethodAsync(CultureInfo culture, SubscriberId subscriberId,
        string returnUrl, string cancelUrl, CancellationToken cancellationToken = default) =>
        ReadAsync<PayPalCreatePaymentMethodResponse>(HttpMethod.Post, $"{subscriberId.Path}/create_payment_method/paypal",
            new { returnUrl, cancelUrl }, LanguageHeaders(culture), cancellationToken);

    /// <summary>Polls for the blinded receipt credential for a subscription payment.</summary>
    public Task<ReceiptCredentialResponse> SubmitReceiptCredentialsAsync(SubscriberId subscriberId,
        ReceiptCredentialRequest request, CancellationToken cancellationToken = default) =>
        ReadReceiptAsync($"{subscriberId.Path}/receipt_credentials",
            new { receiptCredentialRequest = request.Serialize() }, cancellationToken);

    /// <summary>Polls for the blinded receipt credential for a one-time payment.</summary>
    public Task<ReceiptCredentialResponse> SubmitBoostReceiptCredentialsAsync(string paymentIntentId,
        ReceiptCredentialRequest request, DonationProcessor processor, CancellationToken cancellationToken = default) =>
        ReadReceiptAsync("/v1/subscription/boost/receipt_credentials", new
        {
            paymentIntentId,
            receiptCredentialRequest = request.Serialize(),
            processor = processor switch
            {
                DonationProcessor.Stripe => "STRIPE",
                DonationProcessor.PayPal => "BRAINTREE",
                _ => throw new ArgumentOutOfRangeException(nameof(processor))
            }
        }, cancellationToken);

    /// <summary>Sets the default Stripe payment method for a subscription.</summary>
    public Task SetDefaultStripeSubscriptionPaymentMethodAsync(SubscriberId subscriberId, string paymentMethodId,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, $"{subscriberId.Path}/default_payment_method/stripe/{Encode(paymentMethodId)}",
            "", null, cancellationToken);

    /// <summary>Sets the default iDEAL payment method for a subscription.</summary>
    public Task SetDefaultIdealSubscriptionPaymentMethodAsync(SubscriberId subscriberId, string setupIntentId,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, $"{subscriberId.Path}/default_payment_method_for_ideal/{Encode(setupIntentId)}",
            "", null, cancellationToken);

    /// <summary>Sets the default PayPal payment method for a subscription.</summary>
    public Task SetDefaultPayPalSubscriptionPaymentMethodAsync(SubscriberId subscriberId, string paymentMethodId,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, $"{subscriberId.Path}/default_payment_method/braintree/{Encode(paymentMethodId)}",
            "", null, cancellationToken);

    /// <summary>Associates a Google Play Billing purchase token with a subscriber.</summary>
    public Task LinkPlayBillingPurchaseTokenAsync(SubscriberId subscriberId, string purchaseToken,
        CancellationToken cancellationToken = default) =>
        SendAsync(HttpMethod.Post, $"{subscriberId.Path}/playbilling/{Encode(purchaseToken)}", "", null, cancellationToken);

    /// <summary>Redeems a receipt for an archives subscription using account authentication.</summary>
    public Task RedeemArchivesReceiptAsync(ReceiptCredentialPresentation presentation,
        CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Post, "/v1/archives/redeem-receipt",
            new { receiptCredentialPresentation = presentation.Serialize() }, cancellationToken);

    private async Task<T> ReadAsync<T>(HttpMethod method, string path, object? body,
        Dictionary<string, string>? headers, CancellationToken token)
    {
        ChatResponse response = await RequestSubscriptionAsync(method, path, body, headers, token).ConfigureAwait(false);
        EnsurePaymentStatus(response);
        return ServiceResponseMapper.ReadJson<T>(response.Body);
    }

    private async Task SendAsync(HttpMethod method, string path, object? body,
        Dictionary<string, string>? headers, CancellationToken token) =>
        EnsurePaymentStatus(await RequestSubscriptionAsync(method, path, body, headers, token).ConfigureAwait(false));

    private async Task<ReceiptCredentialResponse> ReadReceiptAsync(string path, object body, CancellationToken token)
    {
        ChatResponse response = await RequestSubscriptionAsync(HttpMethod.Post, path, body, null, token).ConfigureAwait(false);
        if (response.StatusCode == 204)
            throw new ServiceStatusException(response);

        EnsurePaymentStatus(response);
        var receipt = ServiceResponseMapper.ReadJson<ReceiptResponse>(response.Body);
        if (receipt.ReceiptCredentialResponse is null)
            throw new MalformedServiceResponseException("The response did not contain a receipt credential.");
        try
        {
            return ReceiptCredentialResponse.Deserialize(receipt.ReceiptCredentialResponse);
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("The response contained an invalid receipt credential.", error);
        }
    }

    private Task<ChatResponse> RequestSubscriptionAsync(HttpMethod method, string path, object? body,
        Dictionary<string, string>? headers, CancellationToken token)
    {
        SignalWebSocket socket = unauthenticated ??
            throw new InvalidOperationException("Configure an unauthenticated socket for payment and subscription requests.");
        ReadOnlyMemory<byte>? bytes = null;
        if (body is not null)
        {
            headers ??= new();
            headers.Add("content-type", "application/json");
            bytes = method == HttpMethod.Put && body is string ? ReadOnlyMemory<byte>.Empty :
                JsonSerializer.SerializeToUtf8Bytes(body, ServiceResponseMapper.JsonOptions);
        }
        return socket.RequestAsync(method, path, bytes, headers, token);
    }

    private static void EnsurePaymentStatus(ChatResponse response)
    {
        if (response.StatusCode is >= 200 and <= 299)
            return;

        if (response.StatusCode == 402 &&
            ServiceResponseMapper.TryReadJson<PaymentFailure>(response.Body)?.ChargeFailure is { } receiptFailure)
            throw new InAppPaymentReceiptCredentialException(response, receiptFailure);
        if (response.StatusCode == 440 &&
            ServiceResponseMapper.TryReadJson<PaymentFailure>(response.Body) is { ChargeFailure: { } chargeFailure } failure &&
            failure.Processor is "STRIPE" or "BRAINTREE" or "GOOGLE_PLAY_BILLING")
            throw new InAppPaymentProcessorException(response, failure.Processor, chargeFailure);

        throw new ServiceStatusException(response);
    }

    private static string Encode(string value) => WebUtility.UrlEncode(value);

    private static Dictionary<string, string> PermitHeaders(string permit) => new() { ["Donation-Permit"] = permit };

    private static Dictionary<string, string> LanguageHeaders(CultureInfo culture)
    {
        ArgumentNullException.ThrowIfNull(culture);
        string language = culture.Equals(CultureInfo.InvariantCulture) ? "" : culture.TwoLetterISOLanguageName;
        if (!culture.IsNeutralCulture && language.Length > 0)
            language += "-" + new RegionInfo(culture.Name).TwoLetterISORegionName;
        return new() { ["Accept-Language"] = language };
    }

    private sealed record ReceiptResponse(byte[]? ReceiptCredentialResponse);
    private sealed record PaymentFailure(string? Processor, PaymentChargeFailure? ChargeFailure);
}
