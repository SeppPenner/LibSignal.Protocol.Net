// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/{donations,one_time_donations,login_purchase,subscriptions}.rs
// and rust/net/chat/src/api/purchase.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Protocol;
using LibSignal.ZkGroup;
using Donations = LibSignal.Net.Grpc.Donations;
using Purchase = LibSignal.Net.Grpc.Purchase;
using BoostResult = LibSignal.Net.Grpc.Purchase.CreateStripeBoostResponse.ResponseOneofCase;

namespace LibSignal.Net;

/// <summary>A method-specific rejection returned in a successful gRPC response.</summary>
/// <typeparam name="TError">The service method's rejection codes.</typeparam>
public sealed class SignalServiceException<TError> : IOException where TError : struct, Enum
{
    internal SignalServiceException(TError error, Exception? inner = null)
        : base($"The Signal service rejected the request ({error}).", inner) => Error = error;

    /// <summary>The rejection code reported by the service.</summary>
    public TError Error { get; }
}

/// <summary>Controls how a redeemed donation badge appears on the profile.</summary>
public enum DonationBadgeVisibility
{
    /// <summary>Keep the badge's existing visibility.</summary>
    DoNotSet,
    /// <summary>Show the badge on the profile.</summary>
    SetVisible,
    /// <summary>Show the badge as the primary badge.</summary>
    SetPrimary,
}

/// <summary>Identifies a donation receipt redemption failure.</summary>
public enum DonationReceiptError
{
    /// <summary>The service rejected the receipt presentation.</summary>
    InvalidReceipt,
    /// <summary>A different account already redeemed the receipt.</summary>
    AlreadyRedeemed,
}

/// <summary>The supported levels for a one-time donation made through Stripe.</summary>
public enum StripeBoostLevel
{
    /// <summary>A one-time donation.</summary>
    OneTime = 1,
    /// <summary>A gift donation.</summary>
    GiftDonation = 100,
}

/// <summary>Identifies a Stripe boost creation failure.</summary>
public enum StripeBoostError
{
    /// <summary>The selected amount, currency, level or payment method was rejected.</summary>
    InvalidSelection,
    /// <summary>The donation permit was rejected.</summary>
    InvalidDonationPermit,
}

/// <summary>The expected receipt level for a Signal Login purchase.</summary>
public enum LoginReceiptLevel
{
    /// <summary>A production Signal Login purchase.</summary>
    Normal = 300,
    /// <summary>A Signal Login sandbox purchase.</summary>
    Sandbox = 301,
}

/// <summary>Identifies a rejection while requesting a receipt credential.</summary>
public enum ReceiptCredentialError
{
    /// <summary>The payment provider is still processing the payment.</summary>
    PaymentStillProcessing,
    /// <summary>The charge did not complete successfully.</summary>
    PaymentRequired,
    /// <summary>The payment provider could not find the purchase.</summary>
    PaymentNotFound,
    /// <summary>The service already issued a credential for another request.</summary>
    ReceiptAlreadyIssued,
    /// <summary>The service could not find a paid invoice for the subscription.</summary>
    NoPaidInvoice,
    /// <summary>The service could not find the subscriber or its subscription.</summary>
    SubscriberNotFound,
}

/// <summary>A service rejection while requesting a receipt credential.</summary>
public sealed class ReceiptCredentialException : IOException
{
    internal ReceiptCredentialException(ReceiptCredentialError error, Purchase.ChargeFailure? chargeFailure = null)
        : base($"The Signal service rejected the receipt credential request ({error}).") =>
        (Error, ChargeFailure) = (error, chargeFailure);

    /// <summary>The service's rejection code.</summary>
    public ReceiptCredentialError Error { get; }

    /// <summary>The payment provider's charge failure information, when supplied.</summary>
    public Purchase.ChargeFailure? ChargeFailure { get; }
}

public sealed partial class SignalGrpcClient
{
    private const ulong SecondsPerDay = 86400;

    /// <summary>Redeems a donation receipt and applies the requested badge visibility.</summary>
    public async Task RedeemDonationReceiptAsync(ReceiptCredentialPresentation presentation, DonationBadgeVisibility visibility,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        if (!Enum.IsDefined(visibility))
            throw new ArgumentOutOfRangeException(nameof(visibility));
        var response = await RedeemDonationReceiptAsync(new Donations.RedeemReceiptRequest
        {
            ReceiptCredentialPresentation = ByteString.CopyFrom(presentation.Serialize()),
            Visible = visibility != DonationBadgeVisibility.DoNotSet,
            Primary = visibility == DonationBadgeVisibility.SetPrimary,
        }, cancellationToken).ConfigureAwait(false);
        switch (response.ResponseCase)
        {
            case Donations.RedeemReceiptResponse.ResponseOneofCase.Success:
                return;
            case Donations.RedeemReceiptResponse.ResponseOneofCase.FailedAuthentication:
                throw new SignalServiceException<DonationReceiptError>(DonationReceiptError.InvalidReceipt);
            case Donations.RedeemReceiptResponse.ResponseOneofCase.AlreadyRedeemed:
                throw new SignalServiceException<DonationReceiptError>(DonationReceiptError.AlreadyRedeemed);
            default:
                throw new InvalidDataException("Missing donation receipt result.");
        }
    }

    /// <summary>Obtains and verifies a batch of permits in the order of the request context.</summary>
    public async Task<DonationPermit[]> CreateDonationPermitsAsync(DonationPermitRequestContext context, ServerPublicParams server,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(server);
        var response = await CreateDonationPermitsAsync(new Donations.CreateDonationPermitsRequest
        {
            DonationPermitsRequest = ByteString.CopyFrom(context.Request.Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        try
        {
            return context.Receive(DonationPermitResponse.Deserialize(response.DonationPermitsResponse.Span),
                server.GetEndorsementPublicKey(), checked((ulong)options.TimeProvider.GetUtcNow().ToUnixTimeSeconds()));
        }
        catch (Exception error) when (error is FormatException or CryptographicException)
        {
            throw new InvalidDataException("The donation permit response is invalid.", error);
        }
    }

    /// <summary>Creates a Stripe payment for a boost and returns its client secret.</summary>
    public async Task<string> CreateStripeBoostAsync(string currency, ulong amount, StripeBoostLevel level,
        Purchase.PaymentMethod paymentMethod, DonationPermit permit, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfZero(amount);
        ArgumentNullException.ThrowIfNull(permit);
        if (!Enum.IsDefined(level))
            throw new ArgumentOutOfRangeException(nameof(level));
        if (paymentMethod is not (Purchase.PaymentMethod.Card or Purchase.PaymentMethod.SepaDebit or Purchase.PaymentMethod.Ideal))
            throw new ArgumentOutOfRangeException(nameof(paymentMethod));
        var response = await CreateStripeBoostAsync(new Purchase.CreateStripeBoostRequest
        {
            Currency = currency,
            Amount = amount,
            Level = (ulong)level,
            PaymentMethod = paymentMethod,
            DonationPermit = ByteString.CopyFrom(permit.Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            BoostResult.ClientSecret => response.ClientSecret,
            BoostResult.InvalidSelection => throw new SignalServiceException<StripeBoostError>(StripeBoostError.InvalidSelection),
            BoostResult.PermitRejected => throw new SignalServiceException<StripeBoostError>(StripeBoostError.InvalidDonationPermit),
            _ => throw new InvalidDataException("Missing Stripe boost result."),
        };
    }

    /// <summary>Receives a verified credential for a paid subscription.</summary>
    public async Task<ReceiptCredential> GetSubscriptionReceiptCredentialAsync(ReadOnlyMemory<byte> subscriberId,
        ReceiptCredentialRequestContext context, ServerPublicParams server, CancellationToken cancellationToken = default)
    {
        if (subscriberId.Length != 32)
            throw new ArgumentException("Expected a 32-byte subscriber identifier.", nameof(subscriberId));
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(server);
        var response = await GetReceiptCredentialAsync(new Purchase.GetReceiptCredentialRequest
        {
            SubscriberId = ByteString.CopyFrom(subscriberId.Span),
            ReceiptCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        if (response.Success is not { } result)
            throw SubscriptionReceiptFailure(response);
        ReceiptCredential credential = ReceiveReceipt(context, server, result.ReceiptCredentialResponse);
        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        int roundUp = now.Ticks % TimeSpan.TicksPerSecond == 0 ? 0 : 1;
        long minimum = now.AddDays(-1).ToUnixTimeSeconds() + roundUp;
        long maximumExclusive = now.AddDays(90).ToUnixTimeSeconds() + roundUp;
        ulong expiration = credential.ExpirationTime;
        if (minimum > 0 && expiration < (ulong)minimum || maximumExclusive <= 0 || expiration >= (ulong)maximumExclusive)
            throw new InvalidDataException("Invalid receipt: expiration time outside of range.");
        return credential;
    }

    /// <summary>Receives a verified Signal Login receipt credential with the expected level and expiration.</summary>
    public async Task<ReceiptCredential> CreateLoginReceiptCredentialAsync(Purchase.PaymentProvider paymentProvider,
        string purchaseIdentifier, ReceiptCredentialRequestContext context, ServerPublicParams server, Timestamp purchaseTime,
        LoginReceiptLevel expectedLevel = LoginReceiptLevel.Normal, CancellationToken cancellationToken = default)
    {
        if (paymentProvider == Purchase.PaymentProvider.Unknown || !Enum.IsDefined(paymentProvider))
            throw new ArgumentOutOfRangeException(nameof(paymentProvider));
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(server);
        ulong expirationDays = expectedLevel switch
        {
            LoginReceiptLevel.Normal => 5 * 366,
            LoginReceiptLevel.Sandbox => 2,
            _ => throw new ArgumentOutOfRangeException(nameof(expectedLevel)),
        };
        var response = await CreateLoginReceiptCredentialAsync(new Purchase.CreateLoginReceiptCredentialRequest
        {
            Processor = paymentProvider,
            PurchaseIdentifier = purchaseIdentifier,
            ReceiptCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        if (response.Result is not { } result)
            throw LoginReceiptFailure(response);
        ReceiptCredential credential = ReceiveReceipt(context, server, result.ReceiptCredentialResponse);
        if (credential.Level != (ulong)expectedLevel)
            throw new InvalidDataException("Invalid receipt level.");
        ulong expected = purchaseTime.EpochMilliseconds / 1000 + expirationDays * SecondsPerDay;
        ulong actual = credential.ExpirationTime;
        if (Math.Max(actual, expected) - Math.Min(actual, expected) > 7 * SecondsPerDay)
            throw new InvalidDataException("Invalid receipt: expiration time outside of range.");
        return credential;
    }

    private static ReceiptCredential ReceiveReceipt(ReceiptCredentialRequestContext context, ServerPublicParams server,
        ByteString bytes)
    {
        try
        {
            return context.Receive(server, ReceiptCredentialResponse.Deserialize(bytes.Span));
        }
        catch (FormatException error)
        {
            throw new InvalidDataException("Can't deserialize receipt credential response.", error);
        }
        catch (CryptographicException error)
        {
            throw new InvalidDataException("Failed to receive receipt credential response.", error);
        }
    }

    private static Exception SubscriptionReceiptFailure(Purchase.GetReceiptCredentialResponse response) => response.ResponseCase switch
    {
        Purchase.GetReceiptCredentialResponse.ResponseOneofCase.SubscriberNotFound => new ReceiptCredentialException(ReceiptCredentialError.SubscriberNotFound),
        Purchase.GetReceiptCredentialResponse.ResponseOneofCase.NoPaidInvoice => new ReceiptCredentialException(ReceiptCredentialError.NoPaidInvoice),
        Purchase.GetReceiptCredentialResponse.ResponseOneofCase.AlreadyRedeemed => new ReceiptCredentialException(ReceiptCredentialError.ReceiptAlreadyIssued),
        Purchase.GetReceiptCredentialResponse.ResponseOneofCase.PaymentRequired => PaymentRequired(response.PaymentRequired.ChargeFailure),
        _ => new InvalidDataException("Missing subscription receipt credential result."),
    };

    private static Exception LoginReceiptFailure(Purchase.CreateLoginReceiptCredentialResponse response) => response.ResponseCase switch
    {
        Purchase.CreateLoginReceiptCredentialResponse.ResponseOneofCase.PaymentStillProcessing => new ReceiptCredentialException(ReceiptCredentialError.PaymentStillProcessing),
        Purchase.CreateLoginReceiptCredentialResponse.ResponseOneofCase.PaymentNotFound => new ReceiptCredentialException(ReceiptCredentialError.PaymentNotFound),
        Purchase.CreateLoginReceiptCredentialResponse.ResponseOneofCase.ReceiptAlreadyIssued => new ReceiptCredentialException(ReceiptCredentialError.ReceiptAlreadyIssued),
        Purchase.CreateLoginReceiptCredentialResponse.ResponseOneofCase.PaymentRequired => PaymentRequired(response.PaymentRequired.ChargeFailure),
        _ => new InvalidDataException("Missing Login receipt credential result."),
    };

    private static Exception PaymentRequired(Purchase.ChargeFailure? failure) => failure is not null &&
        (failure.Processor == Purchase.PaymentProvider.Unknown || !Enum.IsDefined(failure.Processor))
        ? new InvalidDataException("Unknown returned payment provider.")
        : new ReceiptCredentialException(ReceiptCredentialError.PaymentRequired, failure);
}
