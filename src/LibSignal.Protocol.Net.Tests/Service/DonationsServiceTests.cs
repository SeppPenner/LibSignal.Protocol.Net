// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/services/DonationsServiceTest.kt,
// api/subscriptions/ActiveSubscriptionTest.kt and internal/push/exceptions/InAppPaymentProcessorErrorTest.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Payments;
using LibSignal.Service.WebSocket;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks donation permit orchestration and subscription reply interpretation.</summary>
[TestClass]
public sealed class DonationsServiceTests
{
    private static readonly SubscriberId Subscriber = new(new byte[32]);
    private static readonly string SubscriptionPath = "/v1/subscription/" + Subscriber.Serialize();

    /// <summary>Restores a padded subscriber identifier and preserves its value through caller buffer changes.</summary>
    [TestMethod]
    public void SubscriberIdentifierRoundTrip()
    {
        byte[] source = Enumerable.Repeat((byte)255, 32).ToArray();
        var id = new SubscriberId(source);
        string encoded = id.Serialize();
        Assert.AreEqual("__________________________________________8=", encoded);
        var restored = SubscriberId.Parse(encoded);
        Assert.AreEqual(id, restored);
        Assert.AreEqual(id.GetHashCode(), restored.GetHashCode());
        CollectionAssert.AreEqual(source, restored.ToByteArray());
        Array.Clear(source);
        Array.Clear(restored.ToByteArray());
        Assert.AreEqual(encoded, restored.Serialize());
        Assert.AreNotEqual(new SubscriberId(source), restored);
    }

    /// <summary>Passes the acquired permit to each of the three operations that requires it.</summary>
    [TestMethod]
    [DataRow("subscriber", "PUT", "/v1/subscription/", "")]
    [DataRow("intent", "POST", "/v1/subscription/boost/create",
        """{"amount":500,"currency":"USD","level":1,"paymentMethod":"CARD"}""")]
    [DataRow("method", "POST", "/v1/subscription/", "\"\"")]
    public async Task ForwardsPermit(string operation, string method, string path, string body)
    {
        using var fake = new LocalSignalWebSocket();
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var api = new DonationsApi(anonymous, anonymous);
        int permits = 0;
        var service = new DonationsService(api, _ =>
        {
            permits++;
            return Task.FromResult<NetworkResult<string>>(new NetworkResult<string>.Success("permit-x"));
        });
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual(method, request.Verb);
            Assert.AreEqual(operation switch
            {
                "subscriber" => SubscriptionPath,
                "method" => SubscriptionPath + "/create_payment_method?type=CARD",
                _ => path,
            }, request.Path);
            CollectionAssert.Contains(request.Headers, "Donation-Permit: permit-x");
            Assert.AreEqual(body, request.Body.ToStringUtf8());
            await ServiceTransportTests.ReplyAsync(peer, request, 200, """{"clientSecret":"pi_123_secret_test"}""", token);
        });
        switch (operation)
        {
            case "subscriber":
                await service.CreateSubscriberAsync(Subscriber, fake.Token);
                break;
            case "method":
                Assert.AreEqual("pi_123", (await service.CreateStripeSubscriptionPaymentMethodAsync(Subscriber, "CARD", fake.Token)).Id);
                break;
            default:
                Assert.AreEqual("pi_123", (await service.CreateStripeOneTimePaymentIntentAsync("USD", "CARD", 500, 1, fake.Token)).Id);
                break;
        }
        Assert.AreEqual(1, permits);
        await server;
    }

    /// <summary>Propagates a failed permit acquisition before opening the subscriber connection.</summary>
    [TestMethod]
    public async Task RejectedPermitPreventsSubscriberCreation()
    {
        using var fake = new LocalSignalWebSocket();
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var api = new DonationsApi(anonymous, anonymous);
        var rejected = new ServiceStatusException(new ChatResponse(429, null, ["retry-after: 12"], null));
        var service = new DonationsService(api, _ => Task.FromResult<NetworkResult<string>>(
            new NetworkResult<string>.StatusCodeError(rejected)));
        var failure = await Assert.ThrowsExactlyAsync<ServiceStatusException>(() => service.CreateSubscriberAsync(Subscriber, fake.Token));
        Assert.AreSame(rejected, failure);
        Assert.AreEqual(429, failure.StatusCode);
        Assert.AreEqual(WebSocketConnectionState.Disconnected, anonymous.State);
    }

    /// <summary>Checks the active, fallback and absent subscription replies through the normal endpoint.</summary>
    [TestMethod]
    [DataRow("""{"subscription":{"level":2000,"billingCycleAnchor":1636124746.000000000,"endOfCurrentPeriod":1675609546.000000000,"active":true,"cancelAtPeriodEnd":false,"currency":"USD","amount":2000,"status":"active"},"chargeFailure":null}""", true, 1636124746L)]
    [DataRow("""{"subscription":{"level":2000,"active":true,"status":"active"}}""", true, 0L)]
    [DataRow("{}", false, 0L)]
    public async Task ReadsSubscriptionState(string body, bool active, long anchor)
    {
        using var fake = new LocalSignalWebSocket();
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var api = new DonationsApi(anonymous, anonymous);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual(SubscriptionPath, request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 200, body, token);
        });
        ActiveSubscription state = await api.GetSubscriptionAsync(Subscriber, fake.Token);
        Assert.AreEqual(active, state.IsActive);
        Assert.IsFalse(state.IsFailedPayment);
        Assert.IsFalse(state.IsInProgress);
        Assert.AreEqual(!active, state.WillCancelAtPeriodEnd);
        if (active)
        {
            Assert.IsNotNull(state.Subscription);
            Assert.AreEqual(anchor, state.Subscription.BillingCycleAnchor);
            Assert.AreEqual(anchor == 0 ? 0L : 1675609546L, state.Subscription.EndOfCurrentPeriod);
            Assert.AreEqual("STRIPE", state.Subscription.EffectiveProcessor);
            Assert.AreEqual("UNKNOWN", state.Subscription.EffectivePaymentMethod);
        }
        await server;
    }

    /// <summary>Decodes the processor and charge outcome from a rejected subscription change.</summary>
    [TestMethod]
    public async Task ReadsProcessorFailure()
    {
        using var fake = new LocalSignalWebSocket();
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var api = new DonationsApi(anonymous, anonymous);
        var key = new IdempotencyKey(Enumerable.Repeat((byte)255, 16).ToArray());
        Assert.AreEqual("_____________________w==", key.Serialize());
        Assert.AreEqual(key, new IdempotencyKey(key.ToByteArray()));
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual(SubscriptionPath + "/level/2000/USD/_____________________w%3D%3D", request.Path);
            await ServiceTransportTests.ReplyAsync(peer, request, 440, """
                {"processor":"STRIPE","chargeFailure":{"code":"account_closed","message":"test_message","outcomeNetworkStatus":"test_outcomeNetworkStatus","outcomeReason":"test_outcomeReason","outcomeType":"test_outcomeType"}}
                """, token);
        });
        var failure = await Assert.ThrowsExactlyAsync<InAppPaymentProcessorException>(() =>
            api.UpdateSubscriptionLevelAsync(Subscriber, "2000", "USD", key.Serialize(), fake.Token));
        Assert.AreEqual("STRIPE", failure.Processor);
        Assert.AreEqual("account_closed", failure.ChargeFailure.Code);
        Assert.AreEqual("test_message", failure.ChargeFailure.Message);
        Assert.AreEqual("test_outcomeType", failure.ChargeFailure.OutcomeType);
        Assert.AreEqual("test_outcomeNetworkStatus", failure.ChargeFailure.OutcomeNetworkStatus);
        await server;
    }

    /// <summary>Fetches a fresh mandate when the transfer type, locale or cache age changes.</summary>
    [TestMethod]
    public async Task MandateCacheFollowsRequestContext()
    {
        using var fake = new LocalSignalWebSocket();
        await using var anonymous = ServiceTransportTests.OpenChat(fake, false);
        var clock = new FakeTimeProvider();
        var service = new DonationsService(new DonationsApi(anonymous, anonymous), _ => throw new AssertFailedException(), clock);
        Task server = fake.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            foreach (var (type, language, value) in new[]
            {
                ("SEPA_DEBIT", "en-US", "first"),
                ("OTHER", "en-US", "second"),
                ("OTHER", "de-DE", "third"),
                ("OTHER", "de-DE", "fourth"),
            })
            {
                var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("/v1/subscription/bank_mandate/" + type, request.Path);
                CollectionAssert.Contains(request.Headers, "Accept-Language: " + language);
                await ServiceTransportTests.ReplyAsync(peer, request, 200, "{\"mandate\":\"" + value + "\"}", token);
            }
        });
        var english = CultureInfo.GetCultureInfo("en-US");
        var german = CultureInfo.GetCultureInfo("de-DE");
        BankMandate first = await service.GetBankMandateAsync(english, "SEPA_DEBIT", fake.Token);
        Assert.AreEqual("first", first.Mandate);
        Assert.AreSame(first, await service.GetBankMandateAsync(english, "SEPA_DEBIT", fake.Token));
        Assert.AreEqual("second", (await service.GetBankMandateAsync(english, "OTHER", fake.Token)).Mandate);
        Assert.AreEqual("third", (await service.GetBankMandateAsync(german, "OTHER", fake.Token)).Mandate);
        clock.Advance(TimeSpan.FromDays(1) + TimeSpan.FromTicks(1));
        Assert.AreEqual("fourth", (await service.GetBankMandateAsync(german, "OTHER", fake.Token)).Mandate);
        await server;
    }
}
