// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/{subscriptions,login_purchase}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Purchase = LibSignal.Net.Grpc.Purchase;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const ulong ReferencePurchaseTime = 1787260006799;
    private const string ReferencePurchaseIdentifier = "The string, herein described, shall uniquely identify a payment";
    private const ulong PurchaseDaySeconds = 86400;

    /// <summary>Checks the full two-currency product catalog and malformed configuration cases.</summary>
    [TestMethod]
    [DataRow("complete", null)]
    [DataRow("missing backup", "Missing backup configuration.")]
    [DataRow("missing login", "Missing Login configuration.")]
    [DataRow("unknown methods", null)]
    [DataRow("zero duration", "Badge duration was present but zero.")]
    public async Task OriginalPurchaseProductConfiguration(string scenario, string? failure)
    {
        const ulong backupLevel = ulong.MaxValue - 1;
        const ulong loginLevel = ulong.MaxValue - 3;
        var xts = new Purchase.CurrencyConfiguration
        {
            Minimum = 100,
            OneTime = { { 2, new Purchase.AmountList { Amounts = { 100UL, 200UL, 300UL } } } },
            Subscription = { { 10, 1000 }, { 20, 2000 }, { 30, 3000 } },
            BackupSubscription = { { 100, 399 } },
            SupportedPaymentMethods =
                { Purchase.PaymentMethod.Card, Purchase.PaymentMethod.Paypal, Purchase.PaymentMethod.SepaDebit, Purchase.PaymentMethod.Ideal },
        };
        var usd = new Purchase.CurrencyConfiguration
        {
            Minimum = 200,
            OneTime = { { 2, new Purchase.AmountList { Amounts = { 500UL, 1000UL, 2000UL } } } },
            Subscription = { { 10, 500 }, { 20, 1000 }, { 30, 2000 } },
            BackupSubscription = { { 100, 199 } },
            SupportedPaymentMethods = { Purchase.PaymentMethod.AppleAppStore, Purchase.PaymentMethod.GooglePlayBilling },
        };
        var response = new Purchase.GetConfigurationResponse
        {
            Currencies = { { "XTS", xts }, { "USD", usd } },
            BadgeLevels =
            {
                { 2, new Purchase.LevelConfiguration { BadgeId = "sprout", BadgeDurationSeconds = 30 * 86400 } },
                { 10, new Purchase.LevelConfiguration { BadgeId = "star" } },
                { 20, new Purchase.LevelConfiguration { BadgeId = "planet" } },
                { 30, new Purchase.LevelConfiguration { BadgeId = "sun" } },
            },
            Backup = new Purchase.BackupConfiguration
            {
                Levels =
                {
                    { backupLevel, new Purchase.BackupLevelConfiguration
                        { StorageAllowanceBytes = 9UL * 1024 * 1024 * 1024, PlayProductId = "backups-media-tier", MediaTtlDays = 90 } },
                },
                FreeTierMediaDays = 45,
            },
            SepaMaximumEuros = 9000,
            Login = new Purchase.LoginConfiguration
            {
                Level = loginLevel, PlayProductId = "signal-login", PlayOptionId = "signal-login-option", AppStoreProductId = "SignalLogin",
            },
        };
        switch (scenario)
        {
            case "missing backup": response.Backup = null; break;
            case "missing login": response.Login = null; break;
            case "unknown methods":
                response.Currencies["XTS"] = new Purchase.CurrencyConfiguration
                {
                    SupportedPaymentMethods =
                        { Purchase.PaymentMethod.Card, Purchase.PaymentMethod.Unknown, (Purchase.PaymentMethod)999, Purchase.PaymentMethod.SepaDebit },
                };
                break;
            case "zero duration": response.BadgeLevels[2] = new Purchase.LevelConfiguration { BadgeId = "badge", BadgeDurationSeconds = 0 }; break;
        }

        using var fake = new Reply("/org.signal.chat.purchase.ProductConfiguration/GetConfiguration",
            new Purchase.GetConfigurationRequest(), response, expectAuthorization: false);
        using var client = fake.CreateClient(authenticated: true);
        if (failure is not null)
        {
            var error = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetPurchaseProductConfigurationAsync());
            Assert.AreEqual(failure, error.Message);
        }
        else
        {
            var actual = await client.GetPurchaseProductConfigurationAsync();
            Assert.HasCount(2, actual.Currencies);
            var expectedMethods = scenario == "unknown methods"
                ? new[] { Purchase.PaymentMethod.Card, Purchase.PaymentMethod.SepaDebit }
                : new[] { Purchase.PaymentMethod.Card, Purchase.PaymentMethod.Paypal, Purchase.PaymentMethod.SepaDebit, Purchase.PaymentMethod.Ideal };
            CollectionAssert.AreEqual(expectedMethods, actual.Currencies["XTS"].SupportedPaymentMethods.ToArray());
            if (scenario == "complete")
                AssertPurchaseCurrency(xts, actual.Currencies["XTS"]);
            AssertPurchaseCurrency(usd, actual.Currencies["USD"]);
            Assert.HasCount(4, actual.BadgeLevels);
            Assert.AreEqual(new PurchaseBadgeConfiguration("sprout", TimeSpan.FromDays(30)), actual.BadgeLevels[2]);
            Assert.AreEqual(new PurchaseBadgeConfiguration("star", null), actual.BadgeLevels[10]);
            Assert.AreEqual(new PurchaseBadgeConfiguration("planet", null), actual.BadgeLevels[20]);
            Assert.AreEqual(new PurchaseBadgeConfiguration("sun", null), actual.BadgeLevels[30]);
            Assert.AreEqual(response.Backup, actual.Backup);
            Assert.AreEqual(response.Login, actual.Login);
            Assert.AreEqual(9000UL, actual.SepaMaximumEuros);
        }
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks each reference subscription receipt and its exact verified byte representation.</summary>
    [TestMethod]
    [DataRow(3, 0, null)]
    [DataRow(3, 1, "Failed to receive receipt credential response.")]
    [DataRow(-3, 0, "Invalid receipt: expiration time outside of range.")]
    [DataRow(91, 0, "Invalid receipt: expiration time outside of range.")]
    [DataRow(0, 0, null)]
    public async Task OriginalSubscriptionReceipt(int days, int secondOffset, string? failure)
    {
        const long now = 1787260006;
        ulong expiration = (ulong)(now / (long)PurchaseDaySeconds * (long)PurchaseDaySeconds +
            days * (long)PurchaseDaySeconds + secondOffset);
        var server = ServerSecretParams.Generate(DonationFixtureBytes(1));
        var context = PurchaseReceiptContext();
        var issued = context.Request.Issue(server, expiration, 200, DonationFixtureBytes(5));
        var request = new Purchase.GetReceiptCredentialRequest
        {
            SubscriberId = ByteString.CopyFrom(DonationFixtureBytes((byte)'s')),
            ReceiptCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        };
        var response = new Purchase.GetReceiptCredentialResponse
        {
            Success = new() { ReceiptCredentialResponse = ByteString.CopyFrom(issued.Serialize()) },
        };
        using var fake = new Reply("/org.signal.chat.purchase.Subscriptions/GetReceiptCredential", request, response, expectAuthorization: false);
        using var client = fake.CreateClient(new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(now)), authenticated: true);
        Task<ReceiptCredential> Receive() => client.GetSubscriptionReceiptCredentialAsync(request.SubscriberId.Memory, context, server.GetPublicParams());
        await AssertReferenceReceiptAsync(server, context, issued, Receive, failure);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks both receipt levels across four purchase providers and all reference validation failures.</summary>
    [TestMethod]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.GooglePlayBilling, "success", null)]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.AppleAppStore, "success", null)]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.Stripe, "success", null)]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.Braintree, "success", null)]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.GooglePlayBilling, "success", null)]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.AppleAppStore, "success", null)]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.Stripe, "success", null)]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.Braintree, "success", null)]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.GooglePlayBilling, "misaligned", "Failed to receive receipt credential response.")]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.GooglePlayBilling, "misaligned", "Failed to receive receipt credential response.")]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.GooglePlayBilling, "too early", "Invalid receipt: expiration time outside of range.")]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.GooglePlayBilling, "too early", "Invalid receipt: expiration time outside of range.")]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.GooglePlayBilling, "too late", "Invalid receipt: expiration time outside of range.")]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.GooglePlayBilling, "too late", "Invalid receipt: expiration time outside of range.")]
    [DataRow(LoginReceiptLevel.Normal, Purchase.PaymentProvider.GooglePlayBilling, "wrong level", "Invalid receipt level.")]
    [DataRow(LoginReceiptLevel.Sandbox, Purchase.PaymentProvider.GooglePlayBilling, "wrong level", "Invalid receipt level.")]
    public async Task OriginalLoginPurchaseReceipt(LoginReceiptLevel level, Purchase.PaymentProvider processor, string scenario, string? failure)
    {
        ulong purchaseDay = ReferencePurchaseTime / 1000 / PurchaseDaySeconds * PurchaseDaySeconds;
        ulong expirationDays = level == LoginReceiptLevel.Normal ? 5UL * 366 : 2;
        ulong expiration = scenario switch
        {
            "misaligned" => purchaseDay + (expirationDays - 2) * PurchaseDaySeconds + 1,
            "too early" => purchaseDay - 8 * PurchaseDaySeconds,
            "too late" => purchaseDay + (expirationDays + 8) * PurchaseDaySeconds,
            _ => purchaseDay + (expirationDays - 1) * PurchaseDaySeconds,
        };
        var responseLevel = scenario == "wrong level"
            ? level == LoginReceiptLevel.Normal ? LoginReceiptLevel.Sandbox : LoginReceiptLevel.Normal
            : level;
        var server = ServerSecretParams.Generate(DonationFixtureBytes(1));
        var context = PurchaseReceiptContext();
        var issued = context.Request.Issue(server, expiration, (ulong)responseLevel, DonationFixtureBytes(5));
        var request = ReferenceLoginRequest(context, processor);
        var response = new Purchase.CreateLoginReceiptCredentialResponse
        {
            Result = new() { ReceiptCredentialResponse = ByteString.CopyFrom(issued.Serialize()) },
        };
        using var fake = new Reply("/org.signal.chat.purchase.LoginPurchase/CreateLoginReceiptCredential", request, response, expectAuthorization: false);
        using var client = fake.CreateClient(authenticated: true);
        Task<ReceiptCredential> Receive() => client.CreateLoginReceiptCredentialAsync(processor, request.PurchaseIdentifier,
            context, server.GetPublicParams(), new Timestamp(ReferencePurchaseTime), level);
        await AssertReferenceReceiptAsync(server, context, issued, Receive, failure);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks the six original service errors for each receipt endpoint.</summary>
    [TestMethod]
    [DataRow(false, "not found", ReceiptCredentialError.SubscriberNotFound)]
    [DataRow(false, "not paid", ReceiptCredentialError.NoPaidInvoice)]
    [DataRow(false, "already issued", ReceiptCredentialError.ReceiptAlreadyIssued)]
    [DataRow(false, "no charge", ReceiptCredentialError.PaymentRequired)]
    [DataRow(false, "charge without outcome", ReceiptCredentialError.PaymentRequired)]
    [DataRow(false, "charge with outcome", ReceiptCredentialError.PaymentRequired)]
    [DataRow(true, "not found", ReceiptCredentialError.PaymentNotFound)]
    [DataRow(true, "processing", ReceiptCredentialError.PaymentStillProcessing)]
    [DataRow(true, "already issued", ReceiptCredentialError.ReceiptAlreadyIssued)]
    [DataRow(true, "no charge", ReceiptCredentialError.PaymentRequired)]
    [DataRow(true, "charge without outcome", ReceiptCredentialError.PaymentRequired)]
    [DataRow(true, "charge with outcome", ReceiptCredentialError.PaymentRequired)]
    public async Task OriginalPurchaseReceiptErrors(bool login, string scenario, ReceiptCredentialError expected)
    {
        var server = ServerSecretParams.Generate(DonationFixtureBytes(1));
        var context = PurchaseReceiptContext();
        var charge = scenario is "charge without outcome" or "charge with outcome"
            ? new Purchase.ChargeFailure { Processor = Purchase.PaymentProvider.GooglePlayBilling, Code = "code", Message = "message" }
            : null;
        if (scenario == "charge with outcome")
        {
            charge!.OutcomeNetworkStatus = "ons";
            charge.OutcomeReason = "or";
            charge.OutcomeType = "ot";
        }
        var loginRequest = ReferenceLoginRequest(context, Purchase.PaymentProvider.GooglePlayBilling);
        var subscriptionRequest = new Purchase.GetReceiptCredentialRequest
        {
            SubscriberId = ByteString.CopyFrom(DonationFixtureBytes((byte)'s')),
            ReceiptCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        };
        var loginResponse = new Purchase.CreateLoginReceiptCredentialResponse();
        var subscriptionResponse = new Purchase.GetReceiptCredentialResponse();
        switch (scenario)
        {
            case "not found": loginResponse.PaymentNotFound = new(); subscriptionResponse.SubscriberNotFound = new(); break;
            case "processing": loginResponse.PaymentStillProcessing = new() { Description = "error" }; break;
            case "not paid": subscriptionResponse.NoPaidInvoice = new() { Description = "error" }; break;
            case "already issued":
                loginResponse.ReceiptAlreadyIssued = new() { Description = "error" };
                subscriptionResponse.AlreadyRedeemed = new() { Description = "error" };
                break;
            default:
                var required = new Purchase.PaymentRequired { ChargeFailure = charge };
                loginResponse.PaymentRequired = required;
                subscriptionResponse.PaymentRequired = required;
                break;
        }
        using var fake = login
            ? new Reply("/org.signal.chat.purchase.LoginPurchase/CreateLoginReceiptCredential", loginRequest, loginResponse, expectAuthorization: false)
            : new Reply("/org.signal.chat.purchase.Subscriptions/GetReceiptCredential", subscriptionRequest, subscriptionResponse, expectAuthorization: false);
        using var client = fake.CreateClient(authenticated: true);
        Task<ReceiptCredential> Receive() => login
            ? client.CreateLoginReceiptCredentialAsync(loginRequest.Processor, loginRequest.PurchaseIdentifier,
                context, server.GetPublicParams(), new Timestamp(ReferencePurchaseTime))
            : client.GetSubscriptionReceiptCredentialAsync(subscriptionRequest.SubscriberId.Memory, context, server.GetPublicParams());
        var error = await Assert.ThrowsExactlyAsync<ReceiptCredentialException>(Receive);
        Assert.AreEqual(expected, error.Error);
        Assert.AreEqual(charge, error.ChargeFailure);
        Assert.AreEqual(1, fake.Calls);
    }

    private static ReceiptCredentialRequestContext PurchaseReceiptContext() =>
        ReceiptCredentialRequestContext.Create(DonationFixtureBytes(4, 16), DonationFixtureBytes(2));

    private static Purchase.CreateLoginReceiptCredentialRequest ReferenceLoginRequest(ReceiptCredentialRequestContext context,
        Purchase.PaymentProvider processor) => new()
    {
        Processor = processor, PurchaseIdentifier = ReferencePurchaseIdentifier,
        ReceiptCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
    };

    private static async Task AssertReferenceReceiptAsync(ServerSecretParams server, ReceiptCredentialRequestContext context,
        ReceiptCredentialResponse issued, Func<Task<ReceiptCredential>> receive, string? expectedFailure)
    {
        if (expectedFailure is null)
        {
            var expected = context.Receive(server.GetPublicParams(), issued);
            var received = await receive();
            CollectionAssert.AreEqual(expected.Serialize(), received.Serialize());
        }
        else
        {
            var error = await Assert.ThrowsExactlyAsync<InvalidDataException>(receive);
            Assert.AreEqual(expectedFailure, error.Message);
        }
    }

    private static void AssertPurchaseCurrency(Purchase.CurrencyConfiguration expected, PurchaseCurrencyConfiguration actual)
    {
        Assert.AreEqual(expected.Minimum, actual.Minimum);
        Assert.HasCount(expected.OneTime.Count, actual.OneTimeDonationAmounts);
        foreach (var (level, values) in expected.OneTime)
            CollectionAssert.AreEqual(values.Amounts.ToArray(), actual.OneTimeDonationAmounts[level].ToArray());
        CollectionAssert.AreEquivalent(expected.Subscription.ToArray(), actual.SubscriptionAmounts.ToArray());
        CollectionAssert.AreEquivalent(expected.BackupSubscription.ToArray(), actual.BackupSubscriptionAmounts.ToArray());
        CollectionAssert.AreEqual(expected.SupportedPaymentMethods.ToArray(), actual.SupportedPaymentMethods.ToArray());
    }
}
