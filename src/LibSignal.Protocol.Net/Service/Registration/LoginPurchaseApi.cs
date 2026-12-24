// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/RegistrationApiV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Registration;

/// <summary>The payment provider for an unauthenticated Signal Login purchase.</summary>
public enum LoginPurchaseProvider
{
    /// <summary>Stripe handled the purchase.</summary>
    Stripe,
    /// <summary>Braintree handled the purchase.</summary>
    Braintree,
    /// <summary>Google Play Billing handled the purchase.</summary>
    GooglePlayBilling,
    /// <summary>The Apple App Store handled the purchase.</summary>
    AppleAppStore
}

/// <summary>The products and receipt level for a one-time Signal Login purchase.</summary>
/// <param name="Level">The receipt level assigned to the purchase.</param>
/// <param name="PlayProductId">The Google Play product identifier.</param>
/// <param name="AppStoreProductId">The Apple App Store product identifier, when offered.</param>
public sealed record LoginConfiguration(long Level, string PlayProductId, string? AppStoreProductId);

/// <summary>The details available for a failed Signal Login purchase charge.</summary>
/// <param name="Code">The processor's failure code.</param>
/// <param name="Message">The processor's failure message.</param>
/// <param name="OutcomeNetworkStatus">The payment network's outcome status.</param>
/// <param name="OutcomeReason">The processor's outcome reason.</param>
/// <param name="OutcomeType">The category of payment outcome.</param>
public sealed record LoginChargeFailure(string? Code, string? Message, string? OutcomeNetworkStatus, string? OutcomeReason,
    string? OutcomeType);

/// <summary>The Signal Login endpoint's reason for rejecting a receipt request.</summary>
public enum LoginPurchaseFailure
{
    /// <summary>The receipt credential request is invalid.</summary>
    InvalidRequest,
    /// <summary>The payment processor could not collect the payment.</summary>
    PaymentFailed,
    /// <summary>The server rejected an authenticated receipt request.</summary>
    MustBeUnauthenticated,
    /// <summary>The purchase identifier could not be found.</summary>
    PurchaseNotFound,
    /// <summary>The purchase has already been redeemed.</summary>
    AlreadyRedeemed,
    /// <summary>The service rate limited the request.</summary>
    RateLimited
}

/// <summary>A rejected Signal Login configuration or receipt credential request.</summary>
public sealed class LoginPurchaseStatusException : ServiceStatusException
{
    private LoginPurchaseStatusException(ChatResponse response, LoginPurchaseFailure failure) : base(response) => Failure = failure;

    /// <summary>The reason for rejection.</summary>
    public LoginPurchaseFailure Failure { get; }

    /// <summary>The payment processor associated with a failed charge, if supplied.</summary>
    public string? Processor { get; private init; }

    /// <summary>The failed charge details, if supplied.</summary>
    public LoginChargeFailure? ChargeFailure { get; private init; }

    internal static ServiceStatusException Map(ChatResponse response, bool configuration)
    {
        LoginPurchaseFailure? failure = response.StatusCode switch
        {
            429 => LoginPurchaseFailure.RateLimited,
            400 when !configuration => LoginPurchaseFailure.InvalidRequest,
            402 when !configuration => LoginPurchaseFailure.PaymentFailed,
            403 when !configuration => LoginPurchaseFailure.MustBeUnauthenticated,
            404 when !configuration => LoginPurchaseFailure.PurchaseNotFound,
            409 when !configuration => LoginPurchaseFailure.AlreadyRedeemed,
            _ => null
        };
        if (failure is null)
            return new ServiceStatusException(response);
        var charge = failure == LoginPurchaseFailure.PaymentFailed
            ? ServiceResponseMapper.TryReadJson<ChargeFailureBody>(response.Body) : null;
        return new LoginPurchaseStatusException(response, failure.Value)
        {
            Processor = charge?.Processor,
            ChargeFailure = charge?.ChargeFailure
        };
    }

    private sealed record ChargeFailureBody(string? Processor, LoginChargeFailure? ChargeFailure);
}

/// <summary>Uses the unauthenticated Signal Login purchase endpoints for registration without a phone number.</summary>
public sealed class LoginPurchaseApi(PushServiceSocket socket)
{
    /// <summary>Gets the available Signal Login products and receipt level.</summary>
    public async Task<LoginConfiguration> GetLoginConfigurationAsync(CancellationToken cancellationToken = default)
    {
        ChatResponse response = await socket.RequestAsync(HttpMethod.Get, "/v1/subscription/configuration", authenticate: false,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != 200)
            throw LoginPurchaseStatusException.Map(response, configuration: true);
        return ServiceResponseMapper.ReadJson<SubscriptionConfiguration>(response.Body).Login ??
            throw new MalformedServiceResponseException("The response did not contain a Signal Login configuration.");
    }

    /// <summary>Requests a blinded purchase receipt credential. Returns null while the purchase is pending.</summary>
    public async Task<ReceiptCredentialResponse?> CreateLoginPurchaseReceiptCredentialAsync(string purchaseIdentifier,
        ReceiptCredentialRequest request, LoginPurchaseProvider provider, CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            purchaseIdentifier,
            receiptCredentialRequest = request.Serialize(),
            paymentProvider = provider switch
            {
                LoginPurchaseProvider.Stripe => "STRIPE",
                LoginPurchaseProvider.Braintree => "BRAINTREE",
                LoginPurchaseProvider.GooglePlayBilling => "GOOGLE_PLAY_BILLING",
                LoginPurchaseProvider.AppleAppStore => "APPLE_APP_STORE",
                _ => throw new ArgumentOutOfRangeException(nameof(provider))
            }
        };
        ChatResponse response = await socket.RequestAsync(HttpMethod.Post, "/v1/login-purchase/receipt_credentials",
            PushServiceSocket.JsonContent(payload), authenticate: false, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == 204)
            return null;
        if (response.StatusCode != 200)
            throw LoginPurchaseStatusException.Map(response, configuration: false);
        var body = ServiceResponseMapper.ReadJson<ReceiptResponse>(response.Body);
        if (body.ReceiptCredentialResponse is null)
            throw new MalformedServiceResponseException("The response did not contain a purchase receipt credential.");
        try
        {
            return ReceiptCredentialResponse.Deserialize(body.ReceiptCredentialResponse);
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("The response contained an invalid purchase receipt credential.", error);
        }
    }

    private sealed record SubscriptionConfiguration(LoginConfiguration? Login);
    private sealed record ReceiptResponse(byte[]? ReceiptCredentialResponse);
}
