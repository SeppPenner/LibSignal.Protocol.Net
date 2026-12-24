// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/registration/RegistrationApi.kt
// and internal/push/PushServiceSocket.java (Signal-Android v8.40.2).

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
using LibSignal.Service.Account;
using LibSignal.Service.Registration;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks each Android registration request and the service's response classifications.</summary>
[TestClass]
public sealed class RegistrationEndpointTests
{
    private const string Session = "/v1/verification/session";
    private const string IdPath = Session + "/id%2Bescaped";
    private const string Id = "id+escaped";
    private const string Number = "+12025550123";
    private const string Success = """{"id":"id+escaped","nextSms":20,"nextVerificationAttempt":3,"requestedInformation":[],"verified":false}""";
    private const string Challenge = """{"id":"id+escaped","requestedInformation":["captcha"],"verified":false}""";
    private const string Expired = """{"id":"id+escaped","requestedInformation":[],"verified":false}""";
    private const string Verified = """{"id":"id+escaped","requestedInformation":[],"verified":true}""";
    private const string DeliveryError = """{"permanentFailure":true,"reason":"blocked"}""";
    private const string Auth = "Basic KzEyMDI1NTUwMTIzOnNlY3JldA==";
    private const string RegistrationBody = """
        {"sessionId":"id+escaped","accountAttributes":{"registrationId":9,"pniRegistrationId":10,"fetchesMessages":true,
        "discoverableByPhoneNumber":true,"unrestrictedUnidentifiedAccess":false,"voice":true,"video":true},
        "aciIdentityKey":"AQ","pniIdentityKey":"AQ","aciSignedPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},
        "pniSignedPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},"aciPqLastResortPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},
        "pniPqLastResortPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},"skipDeviceTransfer":true,"requireAtomic":true}
        """;
    private const string LinkBody = """
        {"verificationCode":"challenge","accountAttributes":{"fetchesMessages":false,"registrationId":9,
        "pniRegistrationId":10,"name":"device","capabilities":{"storage":true}},
        "aciSignedPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},"pniSignedPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},
        "aciPqLastResortPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},"pniPqLastResortPreKey":{"keyId":1,"publicKey":"Ag","signature":"Aw"},
        "gcmToken":{"gcmRegistrationId":"push","webSocketChannel":true}}
        """;

    /// <summary>Enumerates the managed registration endpoint methods.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(RegistrationApi)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .Select(method => new object[] { method.Name });

    /// <summary>Checks the full request and each mapped status for an endpoint.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var push = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>(),
            () => new SignalCredentials(Number, "secret"), "fixture");
        var clock = new FakeTimeProvider();
        var api = new RegistrationApi(push, clock);
        var token = fake.Token;
        E164 number = E164.Parse(Number);
        var key = new RegistrationPreKey(1, new byte[] { 2 }, new byte[] { 3 });
        var keys = new RegistrationPreKeyCollection(new byte[] { 1 }, key, key);
        var account = new AccountAttributes(9, 10, true, true, null, false);
        var device = new LibSignal.Service.Registration.DeviceAttributes(false, 9, 10, "device",
            new Dictionary<string, bool> { ["storage"] = true });
        Scenario scenario = endpoint switch
        {
            nameof(RegistrationApi.CreateSessionAsync) => new("POST", Session,
                """{"number":"+12025550123","pushToken":"push","pushTokenType":"fcm","mcc":"001","mnc":"02"}""",
                new(200, Success), async () => CheckSession(await api.CreateSessionAsync(number, "push", "001", "02", token)), SessionErrors),
            nameof(RegistrationApi.GetSessionAsync) => new("GET", IdPath,
                null, new(200, Success), async () => CheckSession(await api.GetSessionAsync(Id, token)), SessionErrors),
            nameof(RegistrationApi.UpdateSessionAsync) => new("PATCH", IdPath,
                """{"pushToken":"push","pushTokenType":"fcm","captcha":"proof","pushChallenge":"response","mcc":"001","mnc":"02"}""",
                new(200, Success), async () => CheckSession(await api.UpdateSessionAsync(Id, "push", "proof", "response", "001", "02", token)),
                [new(400), new(403, Failure: RegistrationFailure.TokenRejected), Missing, .. Conflicts]),
            nameof(RegistrationApi.RequestCodeAsync) => new("POST", IdPath + "/code",
                """{"transport":"voice","client":"android-2021-03"}""",
                new(200, Success), async () => CheckSession(await api.RequestCodeAsync(Id, VerificationTransport.Voice, true, "de-DE", token)),
                [new(400, Failure: RegistrationFailure.MalformedRequest), IncorrectRecovery, Missing, .. Conflicts,
                    new(418, Failure: RegistrationFailure.InvalidTransport), .. PollAndDeliveryErrors],
                "Accept-Language: de-DE"),
            nameof(RegistrationApi.VerifyCodeAsync) => new("PUT", IdPath + "/code", """{"code":"123-456"}""",
                new(200, Success), async () => CheckSession(await api.VerifyCodeAsync(Id, "123-456", token)),
                [new(400, Failure: RegistrationFailure.InvalidTransport), new(403, Legacy: LegacyServiceFailure.Unauthorized), Missing,
                    new(409, Verified, RegistrationFailure.AlreadyVerified),
                    new(409, Expired, RegistrationFailure.MustRequestNewCode),
                    new(409, Success, RegistrationFailure.SessionConflict), new(409, "{}"), .. PollAndDeliveryErrors]),
            nameof(RegistrationApi.RegisterAccountAsync) => new("POST", "/v1/registration", RegistrationBody,
                new(200, """{"uuid":"12345678-1234-1234-1234-123456789012","storageCapable":true}"""),
                async () => Assert.IsTrue((await api.RegisterAccountAsync(Id, null, account, keys, keys,
                    skipDeviceTransfer: true, cancellationToken: token)).StorageCapable),
                [.. SessionErrors, new(423, """{"length":4,"timeRemaining":3000}""", RegistrationFailure.RegistrationLocked)]),
            nameof(RegistrationApi.RegisterLinkedDeviceAsync) => new("PUT", "/v1/devices/link", LinkBody,
                new(200, """{"uuid":"12345678-1234-1234-1234-123456789012","pni":"22345678-1234-1234-1234-123456789012","deviceId":"4"}"""),
                async () => Assert.AreEqual(4, (await api.RegisterLinkedDeviceAsync("challenge", device, keys, keys, "push", token)).DeviceId),
                [new(403, Failure: RegistrationFailure.InvalidLinkVerification), new(409, Failure: RegistrationFailure.MissingDeviceCapability),
                    new(411, """{"current":5,"max":5}""", RegistrationFailure.DeviceLimitExceeded),
                    new(422, Failure: RegistrationFailure.InvalidDeviceRegistration), new(429, Failure: RegistrationFailure.RateLimited)]),
            nameof(RegistrationApi.SetRestoreMethodAsync) => new("PUT", "/v1/devices/restore_account/token%2B1",
                """{"method":"LOCAL_BACKUP"}""", new(204), () => api.SetRestoreMethodAsync("token+1", RestoreMethod.LocalBackup, token),
                [new(403), new(404), new(429)]),
            nameof(RegistrationApi.CheckSvr2CredentialsAsync) => new("POST", "/v2/svr/auth/check",
                """{"number":"+12025550123","tokens":["a:b"]}""", new(200, """{"matches":{"a:b":"match"}}"""),
                async () => Assert.AreEqual("match", (await api.CheckSvr2CredentialsAsync(number, ["a:b"], token))["a:b"]),
                [new(400), new(429)]),
            nameof(RegistrationApi.CheckSvr3CredentialsAsync) => new("POST", "/v3/backup/auth/check",
                """{"number":"+12025550123","tokens":["a:b"]}""", new(200, """{"matches":{"a:b":{"status":"match","shareSet":"AQI="}}}"""),
                async () => Assert.AreEqual("AQI=", (await api.CheckSvr3CredentialsAsync(number, ["a:b"], token))["a:b"]
                    .GetProperty("shareSet").GetString()), [new(400), new(429)]),
            _ => throw new AssertFailedException($"Missing registration fixture for {endpoint}.")
        };

        await ExecuteAsync(scenario.Success, scenario.Invoke);
        Reply[] errors = endpoint is nameof(RegistrationApi.SetRestoreMethodAsync) or nameof(RegistrationApi.CheckSvr2CredentialsAsync)
            or nameof(RegistrationApi.CheckSvr3CredentialsAsync) ? scenario.Errors : [.. scenario.Errors, .. LegacyErrors];
        foreach (Reply error in errors)
        {
            await ExecuteAsync(error, async () =>
            {
                var failure = await Assert.ThrowsAsync<ServiceStatusException>(scenario.Invoke);
                Assert.AreEqual(error.Status, failure.StatusCode);
                Assert.AreEqual(8L, failure.RetryAfterSeconds);
                if (error.Legacy is { } legacy)
                {
                    Assert.AreEqual(legacy, ((LegacyServiceStatusException)failure).Failure);
                    return;
                }
                if (error.Failure is null)
                {
                    Assert.AreEqual(typeof(ServiceStatusException), failure.GetType());
                    return;
                }
                var registrationFailure = (RegistrationStatusException)failure;
                Assert.AreEqual(error.Failure.Value, registrationFailure.Failure);
                if (error.Json is Verified or Expired or Challenge or Success)
                    Assert.AreEqual(Id, registrationFailure.Session!.Metadata.Id);
                if (error.Json == DeliveryError)
                    Assert.AreEqual("blocked", registrationFailure.DeliveryFailure!.Reason);
                if (error.Status == 423)
                    Assert.AreEqual(3000, registrationFailure.RegistrationLock!.TimeRemaining);
                if (error.Status == 411)
                    Assert.AreEqual(new DeviceLimit(5, 5), registrationFailure.DeviceLimit);
            });
        }

        void CheckSession(RegistrationSessionMetadataResponse result)
        {
            Assert.AreEqual(Id, result.Metadata.Id);
            Assert.AreEqual(20, result.Metadata.NextSms);
            Assert.AreEqual(clock.GetUtcNow(), result.ReceivedAt);
            Assert.AreEqual(8L, result.RetryAfterSeconds);
        }

        async Task ExecuteAsync(Reply reply, Func<Task> invoke)
        {
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, $"{scenario.Verb} {scenario.Path} HTTP/1.1\r\n");
                StringAssert.Contains(head, "Authorization: " + Auth + "\r\n");
                StringAssert.Contains(head, "X-Signal-Agent: fixture\r\n");
                if (scenario.ExtraHeader is not null)
                    StringAssert.Contains(head, scenario.ExtraHeader + "\r\n");
                if (scenario.Body is null)
                    Assert.HasCount(0, bytes);
                else
                {
                    StringAssert.Contains(head, "Content-Type: application/json\r\n");
                    Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(scenario.Body), JsonNode.Parse(bytes)));
                }

                return (reply.Status, "Retry-After: 8\r\n", Encoding.UTF8.GetBytes(reply.Json ?? ""));
            });

            await invoke();
            await server;
        }
    }

    private static readonly Reply IncorrectRecovery = new(403, Failure: RegistrationFailure.IncorrectRecoveryPassword);
    private static readonly Reply Missing = new(404, Failure: RegistrationFailure.SessionNotFound);
    private static readonly Reply[] Conflicts =
    [
        new(409, Verified, RegistrationFailure.AlreadyVerified), new(409, Challenge, RegistrationFailure.ChallengeRequired),
        new(409, Success, RegistrationFailure.SessionConflict), new(409, "{}")
    ];
    private static readonly Reply[] SessionErrors =
    [
        new(400, Failure: RegistrationFailure.InvalidSessionId), IncorrectRecovery, Missing, .. Conflicts,
        new(502, DeliveryError, RegistrationFailure.DeliveryFailed), new(502, "{}")
    ];
    private static readonly Reply[] PollAndDeliveryErrors =
    [
        new(429, Success, RegistrationFailure.RateLimited), new(429, "{}"),
        new(440, DeliveryError, RegistrationFailure.DeliveryFailed), new(440, "{}")
    ];
    private static readonly Reply[] LegacyErrors =
    [
        new(413, Legacy: LegacyServiceFailure.RateLimited), new(417, Legacy: LegacyServiceFailure.ExpectationFailed),
        new(428, """{"token":"proof","options":["captcha"]}""", Legacy: LegacyServiceFailure.ProofRequired),
        new(499, Legacy: LegacyServiceFailure.ClientExpired), new(508, Legacy: LegacyServiceFailure.ServerRejected)
    ];

    private sealed record Scenario(string Verb, string Path, string? Body, Reply Success, Func<Task> Invoke,
        Reply[] Errors, string? ExtraHeader = null);

    private sealed record Reply(int Status, string? Json = null, RegistrationFailure? Failure = null, LegacyServiceFailure? Legacy = null);
}
