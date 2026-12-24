// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/donations/DonationsApi.kt
// and api/NetworkResultUtil.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Payments;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks every donation and subscription request against a local WebSocket server.</summary>
[TestClass]
public sealed class DonationsApiTests
{
    private const string Root = "/v1/subscription/__________________________________________8=";
    private const string Boost = "/v1/subscription/boost";
    private const string FailedCharge = """{"chargeFailure":{"code":"expired_card","outcomeType":"issuer_declined"}}""";
    private const string ProcessorFailure = """{"processor":"BRAINTREE","chargeFailure":{"code":"expired_card","outcomeType":"issuer_declined"}}""";
    private static readonly SubscriberId Id = new(Enumerable.Repeat((byte)255, 32).ToArray());
    private static readonly CultureInfo Culture = CultureInfo.GetCultureInfo("zh-Hant-TW");

    /// <summary>Enumerates the public donation endpoint methods.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(DonationsApi)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .Select(method => new object[] { method.Name });

    /// <summary>Checks request fields, authentication, successful decoding and mapped errors for one endpoint.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        var context = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]);
        var issuer = ServerSecretParams.Generate();
        var receipt = context.Request.Issue(issuer, 86400, 500, new byte[32]);
        string requestBytes = Convert.ToBase64String(context.Request.Serialize());
        string presentation = Convert.ToBase64String(context.Receive(issuer.GetPublicParams(), receipt)
            .Present(issuer.GetPublicParams(), new byte[32]).Serialize());

        using var fake = new LocalSignalWebSocket();
        using var unexpected = new LocalSignalWebSocket();
        await using var authenticated = ServiceTransportTests.OpenChat(IsAuthenticated(endpoint) ? fake : unexpected, true);
        await using var anonymous = ServiceTransportTests.OpenChat(IsAuthenticated(endpoint) ? unexpected : fake, false);
        var api = new DonationsApi(authenticated, anonymous);
        CancellationToken token = fake.Token;
        Scenario scenario = endpoint switch
        {
            nameof(DonationsApi.GetDonationsConfigurationAsync) => new("GET", "/v1/subscription/configuration", null,
                new(200, """{"currencies":{"EUR":{"oneTime":{"1":[2.5]},"supportedPaymentMethods":["CARD"]}},"levels":{"1":{"badge":{"id":"boost"}}},"backup":{"levels":{"201":{"storageAllowanceBytes":1024}}}}"""),
                async () => Assert.AreEqual(2.5m, (await api.GetDonationsConfigurationAsync(Culture, token)).Currencies["EUR"].OneTime[1][0]), Language),
            nameof(DonationsApi.GetBankMandateAsync) => new("GET", "/v1/subscription/bank_mandate/SEPA_DEBIT", null,
                new(200, """{"mandate":"Localized mandate"}"""),
                async () => Assert.AreEqual("Localized mandate", (await api.GetBankMandateAsync(Culture, "SEPA_DEBIT", token)).Mandate), Language),
            nameof(DonationsApi.GetSubscriptionAsync) => new("GET", Root, null,
                new(200, """{"subscription":{"active":true,"processor":"STRIPE","amount":2.5}}"""),
                async () => Assert.IsTrue((await api.GetSubscriptionAsync(Id, token)).Subscription!.Active), null, MissingSubscriber),
            nameof(DonationsApi.PutSubscriptionAsync) => new("PUT", Root, "",
                new(200, null),
                async () => await api.PutSubscriptionAsync(Id, token), null, MissingSubscriber),
            nameof(DonationsApi.CreateSubscriberAsync) => new("PUT", Root, "",
                new(200, null),
                async () => await api.CreateSubscriberAsync(Id, "permit", token), Permit, MissingSubscriber),
            nameof(DonationsApi.DeleteSubscriptionAsync) => new("DELETE", Root, null,
                new(204, null),
                async () => await api.DeleteSubscriptionAsync(Id, token), null, MissingSubscriber),
            nameof(DonationsApi.UpdateSubscriptionLevelAsync) => new("PUT", Root + "/level/5+00/E%2BUR/nonce", "",
                new(200, null),
                async () => await api.UpdateSubscriptionLevelAsync(Id, "5 00", "E+UR", "nonce", token), null, ProcessorErrors),
            nameof(DonationsApi.CreateStripeOneTimePaymentIntentAsync) => new("POST", Boost + "/create", """{"amount":250,"currency":"EUR","level":1,"paymentMethod":"CARD"}""",
                new(200, """{"clientSecret":"pi_123_secret_value"}"""),
                async () => Assert.AreEqual("pi_123", (await api.CreateStripeOneTimePaymentIntentAsync("EUR", "CARD", 250, 1, "permit", token)).Id), Permit),
            nameof(DonationsApi.CreateStripeSubscriptionPaymentMethodAsync) => new("POST", Root + "/create_payment_method?type=SEPA_DEBIT", "\"\"",
                new(200, """{"clientSecret":"seti_123_secret_value"}"""),
                async () => Assert.AreEqual("seti_123", (await api.CreateStripeSubscriptionPaymentMethodAsync(Id, "SEPA_DEBIT", "permit", token)).Id), Permit),
            nameof(DonationsApi.CreatePayPalOneTimePaymentIntentAsync) => new("POST", Boost + "/paypal/create", """{"amount":250,"currency":"EUR","level":1,"returnUrl":"success","cancelUrl":"cancel"}""",
                new(200, """{"approvalUrl":"approve","paymentId":"pay"}"""),
                async () => Assert.AreEqual("approve", (await api.CreatePayPalOneTimePaymentIntentAsync(Culture, "EUR", 250, 1, "success", "cancel", token)).ApprovalUrl), Language, PayPalValidation),
            nameof(DonationsApi.ConfirmPayPalOneTimePaymentIntentAsync) => new("POST", Boost + "/paypal/confirm", """{"amount":"250","currency":"EUR","level":1,"payerId":"payer","paymentId":"pay","paymentToken":"token"}""",
                new(200, """{"paymentId":"confirmed"}"""),
                async () => Assert.AreEqual("confirmed", (await api.ConfirmPayPalOneTimePaymentIntentAsync("EUR", "250", 1, "payer", "pay", "token", token)).PaymentId), null, [.. PayPalValidation, .. ProcessorErrors]),
            nameof(DonationsApi.CreatePayPalPaymentMethodAsync) => new("POST", Root + "/create_payment_method/paypal", """{"returnUrl":"success","cancelUrl":"cancel"}""",
                new(200, """{"approvalUrl":"approve","token":"approval-token"}"""),
                async () => Assert.AreEqual("approval-token", (await api.CreatePayPalPaymentMethodAsync(Culture, Id, "success", "cancel", token)).Token), Language, MissingSubscriber),
            nameof(DonationsApi.SubmitReceiptCredentialsAsync) => new("POST", Root + "/receipt_credentials", $$"""{"receiptCredentialRequest":"{{requestBytes}}"}""",
                new(200, $$"""{"receiptCredentialResponse":"{{Convert.ToBase64String(receipt.Serialize())}}"}"""),
                async () => Assert.AreEqual(500UL, (await api.SubmitReceiptCredentialsAsync(Id, context.Request, token)).Level), null, ReceiptErrors),
            nameof(DonationsApi.SubmitBoostReceiptCredentialsAsync) => new("POST", Boost + "/receipt_credentials", $$"""{"paymentIntentId":"pay","receiptCredentialRequest":"{{requestBytes}}","processor":"BRAINTREE"}""",
                new(200, $$"""{"receiptCredentialResponse":"{{Convert.ToBase64String(receipt.Serialize())}}"}"""),
                async () => Assert.AreEqual(86400UL, (await api.SubmitBoostReceiptCredentialsAsync("pay", context.Request, DonationProcessor.PayPal, token)).ExpirationTime), null, ReceiptErrors),
            nameof(DonationsApi.SetDefaultStripeSubscriptionPaymentMethodAsync) => new("POST", Root + "/default_payment_method/stripe/pm%2F123", "\"\"",
                new(200, null),
                async () => await api.SetDefaultStripeSubscriptionPaymentMethodAsync(Id, "pm/123", token)),
            nameof(DonationsApi.SetDefaultIdealSubscriptionPaymentMethodAsync) => new("POST", Root + "/default_payment_method_for_ideal/seti%2F123", "\"\"",
                new(200, null),
                async () => await api.SetDefaultIdealSubscriptionPaymentMethodAsync(Id, "seti/123", token)),
            nameof(DonationsApi.SetDefaultPayPalSubscriptionPaymentMethodAsync) => new("POST", Root + "/default_payment_method/braintree/pm%2F123", "\"\"",
                new(200, null),
                async () => await api.SetDefaultPayPalSubscriptionPaymentMethodAsync(Id, "pm/123", token)),
            nameof(DonationsApi.LinkPlayBillingPurchaseTokenAsync) => new("POST", Root + "/playbilling/play%2F123", "\"\"",
                new(200, null),
                async () => await api.LinkPlayBillingPurchaseTokenAsync(Id, "play/123", token)),
            nameof(DonationsApi.RedeemArchivesReceiptAsync) => new("POST", "/v1/archives/redeem-receipt", $$"""{"receiptCredentialPresentation":"{{presentation}}"}""",
                new(200, null),
                async () => await api.RedeemArchivesReceiptAsync(CreatePresentation(context, issuer, receipt), token)),
            nameof(DonationsApi.RedeemReceiptAsync) => new("POST", "/v1/donation/redeem-receipt", $$"""{"receiptCredentialPresentation":"{{presentation}}","visible":true,"primary":false}""",
                new(200, null),
                async () => await api.RedeemReceiptAsync(CreatePresentation(context, issuer, receipt), true, false, token)),
            nameof(DonationsApi.CreatePermitsAsync) => new("POST", "/v1/donation/permit", """{"permitRequest":"AQ=="}""",
                new(200, """{"permitResponse":"AgM="}"""),
                async () => CollectionAssert.AreEqual(new byte[] { 2, 3 }, await api.CreatePermitsAsync(new byte[] { 1 }, token)), null, [new(429)]),
            _ => throw new AssertFailedException($"Missing local fixture for {endpoint}.")
        };

        Reply[] errors = scenario.Errors ?? [new(500)];
        Task server = fake.RunAsync(async (ssl, upgrade, serverToken) =>
        {
            if (IsAuthenticated(endpoint))
                StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            else
                Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());

            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
            foreach (Reply reply in new[] { scenario.Success }.Concat(errors))
            {
                var request = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                Assert.AreEqual(scenario.Method, request.Verb);
                Assert.AreEqual(scenario.Path, request.Path);
                Assert.AreEqual(scenario.Body is not null, request.HasBody);
                Assert.HasCount((scenario.Body is null ? 0 : 1) + (scenario.Header is null ? 0 : 1), request.Headers);
                if (scenario.Header is not null)
                    CollectionAssert.Contains(request.Headers, scenario.Header);
                if (scenario.Body is not null)
                {
                    CollectionAssert.Contains(request.Headers, "content-type: application/json");
                    string actual = request.Body.ToStringUtf8();
                    if (scenario.Body.Length == 0)
                        Assert.AreEqual("", actual);
                    else
                        Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(scenario.Body), JsonNode.Parse(actual)));
                }

                await ServiceTransportTests.ReplyAsync(peer, request, reply.Status, reply.Json, serverToken, "Retry-After: 12");
            }
        });

        await scenario.Invoke();
        foreach (Reply error in errors)
        {
            var failure = await Assert.ThrowsAsync<ServiceStatusException>(scenario.Invoke);
            Assert.AreEqual(error.ExceptionType ?? typeof(ServiceStatusException), failure.GetType());
            Assert.AreEqual((int)error.Status, failure.StatusCode);
            Assert.AreEqual(12L, failure.RetryAfterSeconds);
            switch (failure)
            {
                case InAppPaymentProcessorException processor:
                    Assert.AreEqual("BRAINTREE", processor.Processor);
                    Assert.AreEqual("expired_card", processor.ChargeFailure.Code);
                    break;
                case InAppPaymentReceiptCredentialException receiptError:
                    Assert.AreEqual("issuer_declined", receiptError.ChargeFailure.OutcomeType);
                    break;
            }
        }
        await server;
    }

    private static bool IsAuthenticated(string endpoint) =>
        endpoint is nameof(DonationsApi.RedeemReceiptAsync) or nameof(DonationsApi.RedeemArchivesReceiptAsync)
            or nameof(DonationsApi.CreatePermitsAsync);

    private static ReceiptCredentialPresentation CreatePresentation(ReceiptCredentialRequestContext context,
        ServerSecretParams issuer, ReceiptCredentialResponse receipt) =>
        context.Receive(issuer.GetPublicParams(), receipt).Present(issuer.GetPublicParams(), new byte[32]);

    private const string Language = "Accept-Language: zh-TW";
    private const string Permit = "Donation-Permit: permit";
    private static readonly Reply[] MissingSubscriber = [new(403), new(404)];
    private static readonly Reply[] PayPalValidation = [new(400), new(409)];
    private static readonly Reply[] ProcessorErrors =
        [new(440, ProcessorFailure, typeof(InAppPaymentProcessorException)), new(440, "{}")];
    private static readonly Reply[] ReceiptErrors =
        [new(204), new(402, FailedCharge, typeof(InAppPaymentReceiptCredentialException)), new(402, "{}")];

    private sealed record Scenario(string Method, string Path, string? Body, Reply Success, Func<Task> Invoke,
        string? Header = null, Reply[]? Errors = null);

    private sealed record Reply(uint Status, string? Json = null, Type? ExceptionType = null);
}
