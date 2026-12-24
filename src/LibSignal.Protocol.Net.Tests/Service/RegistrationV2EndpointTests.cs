// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/network/src/main/java/org/signal/network/api/RegistrationApiV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Registration;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks current Android registration requests against a local HTTPS service.</summary>
[TestClass]
public sealed class RegistrationV2EndpointTests
{
    private const string AccountId = "12345678-1234-1234-1234-123456789012";
    private const string Number = "+12025550123";
    private const string Session = "/v1/verification/session";
    private const string SessionId = "session";
    private const string SessionJson = """{"id":"session","allowedToRequestCode":true,"nextSms":20,"requestedInformation":[],"verified":false}""";
    private const string LinkJson = """
        {"verificationCode":"verification","accountAttributes":{"fetchesMessages":true,"registrationId":9},
         "aciSignedPreKey":{"keyId":1,"publicKey":"Ag==","signature":"Aw=="},
         "aciPqLastResortPreKey":{"keyId":1,"publicKey":"Ag==","signature":"Aw=="}}
        """;

    /// <summary>Enumerates current registration endpoints and the three registration proof variants.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(RegistrationApiV2)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .SelectMany(method => method.Name == nameof(RegistrationApiV2.RegisterAccountAsync)
            ? new[] { new object[] { method.Name, "phone" }, new object[] { method.Name, "receipt" }, new object[] { method.Name, "recovery" } }
            : new[] { new object[] { method.Name, "" } });

    /// <summary>Keeps both numbers in a server correction and preserves an incomplete response as an HTTP error.</summary>
    [TestMethod]
    [DataRow(false, true)]
    [DataRow(true, true)]
    [DataRow(false, false)]
    [DataRow(true, false)]
    public async Task NumberNormalizationReply(bool current, bool complete)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>());
        const string normalized = "+12025550124";
        string body = complete
            ? $$"""{"originalNumber":"{{Number}}","normalizedNumber":"{{normalized}}"}"""
            : $$"""{"originalNumber":"{{Number}}"}""";
        Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
        {
            StringAssert.StartsWith(head, $"POST {Session} HTTP/1.1");
            Assert.AreEqual(Number, JsonNode.Parse(bytes)!["number"]!.GetValue<string>());
            return (400, "Retry-After: 6\r\n", Encoding.UTF8.GetBytes(body));
        });
        E164 phone = E164.Parse(Number);
        Func<Task> create = current
            ? () => new RegistrationApiV2(socket).CreateSessionAsync(phone, cancellationToken: fake.Token)
            : () => new RegistrationApi(socket).CreateSessionAsync(phone, cancellationToken: fake.Token);
        ServiceStatusException result = await Assert.ThrowsAsync<ServiceStatusException>(create);
        Assert.AreEqual(400, result.StatusCode);
        Assert.AreEqual(6L, result.RetryAfterSeconds);
        CollectionAssert.AreEqual(Encoding.UTF8.GetBytes(body), result.Body!.Value.ToArray());
        if (complete)
        {
            var correction = (PhoneNumberNormalizationException)result;
            Assert.AreEqual(Number, correction.OriginalNumber);
            Assert.AreEqual(normalized, correction.NormalizedNumber);
        }
        else
        {
            Assert.IsFalse(result is PhoneNumberNormalizationException);
        }
        await server;
    }

    /// <summary>Verifies the anonymous and explicitly authenticated requests and their error conversions.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint, string proof)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>(),
            () => new SignalCredentials("ambient", "unused"));
        var clock = new FakeTimeProvider();
        var api = new RegistrationApiV2(socket, clock);
        var token = fake.Token;
        E164 phone = E164.Parse(Number);
        var aci = new Aci(Guid.Parse(AccountId));
        var prekey = new RegistrationPreKey(1, new byte[] { 2 }, new byte[] { 3 });
        var keys = new RegistrationPreKeyCollection(new byte[] { 1 }, prekey, prekey);
        var receiptIssuer = ServerSecretParams.Generate();
        var receiptContext = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]);
        var receipt = receiptContext.Receive(receiptIssuer.GetPublicParams(),
            receiptContext.Request.Issue(receiptIssuer, 86400, 202, new byte[32])).Present(receiptIssuer.GetPublicParams(), new byte[32]);

        bool withPhone = proof == "phone";
        bool recovery = proof == "recovery";
        string accountUser = withPhone ? Number : recovery ? AccountId : "no_number";
        var attributes = new RegistrationAccountAttributesV2(9, true, false,
            PniRegistrationId: withPhone || recovery ? 10 : null, DiscoverableByPhoneNumber: withPhone ? true : null);
        var registration = new RegisterAccountV2Request("secret", attributes, keys,
            Number: withPhone ? phone : null, PniKeys: withPhone || recovery ? keys : null, SessionId: withPhone ? SessionId : null,
            RecoveryPassword: recovery ? "recover" : null, Receipt: proof == "receipt" ? receipt : null,
            RecoverAci: recovery ? aci : null, Totp: recovery ? 123456U : null);

        Scenario scenario = endpoint switch
        {
            nameof(RegistrationApiV2.CreateSessionAsync) => new("POST", Session,
                """{"number":"+12025550123","pushToken":null,"pushTokenType":null,"mcc":"001","mnc":null}""", new(200, SessionJson),
                async () => CheckSession(await api.CreateSessionAsync(phone, mcc: "001", cancellationToken: token)),
                [new(422, Failure: RegistrationV2Failure.InvalidRequest), new(429, Failure: RegistrationV2Failure.RateLimited)]),
            nameof(RegistrationApiV2.GetSessionAsync) => new("GET", Session + "/session", null, new(200, SessionJson),
                async () => CheckSession(await api.GetSessionAsync(SessionId, token)),
                [new(400, Failure: RegistrationV2Failure.InvalidRequest), NoSession, new(422, Failure: RegistrationV2Failure.InvalidSession)]),
            nameof(RegistrationApiV2.UpdateSessionAsync) => new("PATCH", Session + "/session",
                """{"captcha":null,"pushToken":"push","pushTokenType":"fcm","pushChallenge":"challenge","mcc":null,"mnc":null}""",
                new(200, SessionJson),
                async () => CheckSession(await api.UpdateSessionAsync(SessionId, "push", pushChallenge: "challenge", cancellationToken: token)),
                [InvalidRequest, new(403, Failure: RegistrationV2Failure.TokenRejected), NoSession,
                    new(409, Failure: RegistrationV2Failure.UpdateRejected), PollLimit]),
            nameof(RegistrationApiV2.RequestCodeAsync) => new("POST", Session + "/session/code",
                """{"transport":"voice","client":"android-2021-03"}""", new(200, SessionJson),
                async () => CheckSession(await api.RequestCodeAsync(SessionId, VerificationTransport.Voice, true, "de-DE", token)),
                [new(400, Failure: RegistrationV2Failure.InvalidSession), NoSession, Conflict,
                    new(418, SessionJson, RegistrationV2Failure.TransportUnavailable), PollLimit,
                    new(440, """{"reason":"blocked","permanentFailure":true}""", RegistrationV2Failure.DeliveryFailed)],
                ExtraHeader: "Accept-Language: de-DE"),
            nameof(RegistrationApiV2.VerifyCodeAsync) => new("PUT", Session + "/session/code", """{"code":"123456"}""",
                new(200, SessionJson), async () => CheckSession(await api.VerifyCodeAsync(SessionId, "123456", token)),
                [new(400, Failure: RegistrationV2Failure.InvalidSession), NoSession, Conflict, PollLimit]),
            nameof(RegistrationApiV2.RegisterAccountAsync) => new("POST", "/v1/registration", null,
                new(200, $$"""{"uuid":"{{AccountId}}","storageCapable":true,"reregistration":false,"authCredentialSalt":"AQI="}"""),
                async () =>
                {
                    var account = await api.RegisterAccountAsync(registration, token);
                    Assert.AreEqual(aci.Uuid, account.Aci);
                    Assert.AreEqual("AQI=", account.AuthCredentialSalt);
                },
                [
                    new(400, Failure: proof == "receipt" ? RegistrationV2Failure.InvalidReceipt : RegistrationV2Failure.InvalidRequest),
                    new(401, Failure: RegistrationV2Failure.UnverifiedSession),
                    new(403, Failure: RegistrationV2Failure.IncorrectRecoveryPassword),
                    new(409, Failure: RegistrationV2Failure.DeviceTransferPossible),
                    new(422, Failure: RegistrationV2Failure.InvalidRequest),
                    new(423, """{"length":4,"timeRemaining":3000}""", RegistrationV2Failure.RegistrationLocked),
                    new(429, Failure: RegistrationV2Failure.RateLimited),
                    new(441, """{"hasTotpKey":true,"webAuthnParameters":{"challenge":"AQI=","timeoutSeconds":15,"allowedCredentialIds":["AwQ="]}}""",
                        RegistrationV2Failure.TwoFactorRequired),
                    new(499, Failure: RegistrationV2Failure.PostQuantumRatchetRequired)
                ], Authorization: Basic(accountUser), Validate: VerifyRegistration),
            nameof(RegistrationApiV2.RegisterLinkedDeviceAsync) => new("PUT", "/v1/devices/link", LinkJson,
                new(200, """{"deviceId":4}"""), async () => Assert.AreEqual(4,
                    (await api.RegisterLinkedDeviceAsync(aci, "secret", "verification",
                        new RegistrationDeviceAttributesV2(true, 9, null, null, null), keys, cancellationToken: token)).DeviceId),
                [new(403, Failure: RegistrationV2Failure.InvalidLinkVerification), new(409, Failure: RegistrationV2Failure.MissingDeviceCapability),
                    new(411, Failure: RegistrationV2Failure.DeviceLimitExceeded), new(422, Failure: RegistrationV2Failure.InvalidRequest),
                    new(429, Failure: RegistrationV2Failure.RateLimited)], Authorization: Basic(AccountId)),
            nameof(RegistrationApiV2.CheckSvr2CredentialsAsync) => new("POST", "/v2/svr/auth/check",
                """{"number":"+12025550123","tokens":["a:b:c","x:y"]}""", new(200, """{"matches":{"a:b:c":"match","x:y":"no-match"}}"""),
                async () =>
                {
                    var result = await api.CheckSvr2CredentialsAsync(phone, [new EnclaveAuth("a", "b:c"), new EnclaveAuth("x", "y")], token);
                    Assert.AreEqual("b:c", result.ValidCredential!.Password);
                    Assert.AreEqual("no-match", result.Matches["x:y"]);
                },
                [InvalidRequest, new(401, Failure: RegistrationV2Failure.Unauthorized), new(422, Failure: RegistrationV2Failure.InvalidRequest)]),
            nameof(RegistrationApiV2.SetRestoreMethodAsync) => new("PUT", "/v1/devices/restore_account/token+1",
                """{"method":"LOCAL_BACKUP"}""", new(204), () => api.SetRestoreMethodAsync("token 1", RestoreMethod.LocalBackup, token),
                [InvalidRequest, new(429, Failure: RegistrationV2Failure.RateLimited)]),
            _ => throw new AssertFailedException($"Missing Android registration V2 fixture for {endpoint}.")
        };

        foreach (Reply reply in new[] { scenario.Success }.Concat(scenario.Failures))
        {
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, $"{scenario.Verb} {scenario.Path} HTTP/1.1");
                if (scenario.Authorization is null)
                    Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                else
                    StringAssert.Contains(head, "Authorization: " + scenario.Authorization);
                if (scenario.ExtraHeader is not null)
                    StringAssert.Contains(head, scenario.ExtraHeader);
                if (scenario.Json is not null || scenario.Validate is not null)
                {
                    StringAssert.Contains(head, "Content-Type: application/json");
                    var json = JsonNode.Parse(bytes)!;
                    if (scenario.Json is not null)
                        Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(scenario.Json), json));
                    scenario.Validate?.Invoke(json);
                }
                else
                    Assert.HasCount(0, bytes);
                return (reply.Status, "Retry-After: 6\r\n", Encoding.UTF8.GetBytes(reply.Json ?? ""));
            });

            if (reply.Failure is { } failure)
            {
                var error = await Assert.ThrowsExactlyAsync<RegistrationV2StatusException>(scenario.Invoke);
                Assert.AreEqual(reply.Status, error.StatusCode);
                Assert.AreEqual(failure, error.Failure);
                Assert.AreEqual(6L, error.RetryAfterSeconds);
                if (reply.Json == SessionJson)
                    CheckSession(error.Session!);
                if (reply.Status == 423)
                    Assert.AreEqual(3000, error.RegistrationLock!.TimeRemaining);
                if (reply.Status == 440)
                    Assert.AreEqual("blocked", error.DeliveryFailure!.Reason);
                if (reply.Status == 441)
                {
                    Assert.IsTrue(error.Mfa!.HasTotpKey);
                    CollectionAssert.AreEqual(new byte[] { 3, 4 }, error.Mfa.WebAuthnParameters!.AllowedCredentialIds!.Single());
                }
            }
            else
                await scenario.Invoke();
            await server;
        }

        void CheckSession(RegistrationSessionResponseV2 session)
        {
            Assert.AreEqual(SessionId, session.Metadata.Id);
            Assert.AreEqual(20L, session.Metadata.NextSms);
            Assert.AreEqual(clock.GetUtcNow(), session.ReceivedAt);
            Assert.AreEqual(6L, session.RetryAfterSeconds);
        }

        void VerifyRegistration(JsonNode json)
        {
            Assert.AreEqual("AQ", json["aciIdentityKey"]!.GetValue<string>());
            Assert.AreEqual("Ag==", json["aciSignedPreKey"]!["publicKey"]!.GetValue<string>());
            Assert.AreEqual("Aw==", json["aciPqLastResortPreKey"]!["signature"]!.GetValue<string>());
            Assert.IsTrue(json["requireAtomic"]!.GetValue<bool>());
            Assert.AreEqual(false, json["skipDeviceTransfer"]!.GetValue<bool>());
            var advertised = json["accountAttributes"]!.AsObject();
            Assert.AreEqual(withPhone, advertised.ContainsKey("discoverableByPhoneNumber"));
            Assert.AreEqual(withPhone || recovery, advertised.ContainsKey("pniRegistrationId"));

            if (withPhone)
            {
                Assert.AreEqual(SessionId, json["sessionId"]!.GetValue<string>());
                Assert.IsTrue(json.AsObject().ContainsKey("receiptCredentialPresentation"));
                Assert.IsNull(json["receiptCredentialPresentation"]);
                Assert.IsTrue(advertised.ContainsKey("registrationLock"));
            }
            else if (recovery)
            {
                Assert.AreEqual("recover", json["recoveryPassword"]!.GetValue<string>());
                Assert.AreEqual(123456U, json["totp"]!.GetValue<uint>());
                Assert.AreEqual("AQ", json["pniIdentityKey"]!.GetValue<string>());
                Assert.IsFalse(json.AsObject().ContainsKey("webAuthnResponse"));
            }
            else
            {
                Assert.AreEqual(Convert.ToBase64String(receipt.Serialize()), json["receiptCredentialPresentation"]!.GetValue<string>());
                Assert.IsFalse(json.AsObject().ContainsKey("pniIdentityKey"));
                Assert.IsFalse(json.AsObject().ContainsKey("sessionId"));
                Assert.IsFalse(advertised.ContainsKey("registrationLock"));
            }
        }
    }

    private static string Basic(string username) => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(username + ":secret"));

    private static readonly Reply NoSession = new(404, Failure: RegistrationV2Failure.SessionNotFound);
    private static readonly Reply InvalidRequest = new(400, Failure: RegistrationV2Failure.InvalidRequest);
    private static readonly Reply Conflict = new(409, SessionJson, RegistrationV2Failure.SessionConflict);
    private static readonly Reply PollLimit = new(429, SessionJson, RegistrationV2Failure.RateLimited);

    private sealed record Scenario(string Verb, string Path, string? Json, Reply Success, Func<Task> Invoke, Reply[] Failures,
        string? Authorization = null, string? ExtraHeader = null, Action<JsonNode>? Validate = null);
    private sealed record Reply(int Status, string? Json = null, RegistrationV2Failure? Failure = null);
}
