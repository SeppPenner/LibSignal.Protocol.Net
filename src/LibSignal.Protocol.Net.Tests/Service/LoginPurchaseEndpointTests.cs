// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/network/src/main/java/org/signal/network/api/RegistrationApiV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Registration;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks the Signal Login purchase requests used in registration.</summary>
[TestClass]
public sealed class LoginPurchaseEndpointTests
{
    /// <summary>Enumerates the purchase endpoints.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(LoginPurchaseApi)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly).Select(method => new object[] { method.Name });

    /// <summary>Checks the unauthenticated purchase request, response and endpoint-specific failures.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        using var client = ServiceApiTests.CreateHttpClient(fake);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, System.Net.Http.HttpClient>(),
            () => new SignalCredentials("device", "secret"));
        var api = new LoginPurchaseApi(socket);
        var token = fake.Token;
        var request = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]).Request;
        var receipt = request.Issue(ServerSecretParams.Generate(), 86400, 202, new byte[32]);
        bool configuration = endpoint switch
        {
            nameof(LoginPurchaseApi.GetLoginConfigurationAsync) => true,
            nameof(LoginPurchaseApi.CreateLoginPurchaseReceiptCredentialAsync) => false,
            _ => throw new AssertFailedException($"Missing Signal Login fixture for {endpoint}.")
        };

        Reply[] cases = configuration ?
            [new(200, """{"login":{"level":202,"playProductId":"play","appStoreProductId":"apple"}}"""),
                new(429, Failure: LoginPurchaseFailure.RateLimited)] :
            [
                new(200, $$"""{"receiptCredentialResponse":"{{Convert.ToBase64String(receipt.Serialize())}}"}"""), new(204),
                new(400, "invalid response", LoginPurchaseFailure.InvalidRequest),
                new(402, """{"processor":"STRIPE","chargeFailure":{"code":"expired","outcomeReason":"card_expired"}}""",
                    LoginPurchaseFailure.PaymentFailed),
                new(402, "invalid JSON", LoginPurchaseFailure.PaymentFailed),
                new(403, Failure: LoginPurchaseFailure.MustBeUnauthenticated), new(404, Failure: LoginPurchaseFailure.PurchaseNotFound),
                new(409, Failure: LoginPurchaseFailure.AlreadyRedeemed), new(429, Failure: LoginPurchaseFailure.RateLimited)
            ];

        foreach (Reply reply in cases)
        {
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                if (configuration)
                {
                    StringAssert.StartsWith(head, "GET /v1/subscription/configuration HTTP/1.1");
                    Assert.HasCount(0, bytes);
                }
                else
                {
                    StringAssert.StartsWith(head, "POST /v1/login-purchase/receipt_credentials HTTP/1.1");
                    StringAssert.Contains(head, "Content-Type: application/json");
                    var json = JsonNode.Parse(bytes)!;
                    Assert.AreEqual("id", json["purchaseIdentifier"]!.GetValue<string>());
                    Assert.AreEqual(Convert.ToBase64String(request.Serialize()), json["receiptCredentialRequest"]!.GetValue<string>());
                    Assert.AreEqual("GOOGLE_PLAY_BILLING", json["paymentProvider"]!.GetValue<string>());
                }
                return (reply.Status, "Retry-After: 6\r\n", Encoding.UTF8.GetBytes(reply.Body ?? ""));
            });

            if (reply.Failure is { } failure)
            {
                var error = await Assert.ThrowsExactlyAsync<LoginPurchaseStatusException>(() => configuration
                    ? api.GetLoginConfigurationAsync(token) : FetchCredentialAsync());
                Assert.AreEqual(failure, error.Failure);
                Assert.AreEqual(reply.Status, error.StatusCode);
                Assert.AreEqual(6L, error.RetryAfterSeconds);
                if (reply.Status == 402)
                {
                    Assert.AreEqual(reply.Body == "invalid JSON" ? null : "STRIPE", error.Processor);
                    Assert.AreEqual(reply.Body == "invalid JSON" ? null : "card_expired", error.ChargeFailure?.OutcomeReason);
                }
            }
            else if (configuration)
                Assert.AreEqual(new LoginConfiguration(202, "play", "apple"), await api.GetLoginConfigurationAsync(token));
            else
            {
                var result = await FetchCredentialAsync();
                if (reply.Status == 204)
                    Assert.IsNull(result);
                else
                    CollectionAssert.AreEqual(receipt.Serialize(), result!.Serialize());
            }

            await server;
        }

        Task<ReceiptCredentialResponse?> FetchCredentialAsync() =>
            api.CreateLoginPurchaseReceiptCredentialAsync("id", request, LoginPurchaseProvider.GooglePlayBilling, token);
    }

    private sealed record Reply(int Status, string? Body = null, LoginPurchaseFailure? Failure = null);
}
