// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/ws/registration/request.rs and rust/net/chat/src/api.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class RegistrationServiceTests
{
    /// <summary>Applies the HTTP 440 defaults while rejecting wrongly typed fields.</summary>
    [TestMethod]
    [DataRow("{}", "", false, true)]
    [DataRow("""{"reason":"x"}""", "x", false, true)]
    [DataRow("""{"permanentFailure":true}""", "", true, true)]
    [DataRow("""{"reason":null}""", "", false, false)]
    [DataRow("""{"permanentFailure":"true"}""", "", false, false)]
    public void RegistrationCodeDeliveryDefaults(string json, string reason, bool permanent, bool classified)
    {
        var response = new ChatResponse(440, null, ["content-type: application/json"], Encoding.UTF8.GetBytes(json));
        var error = RegistrationErrors.ForSession(response, null, HttpMethod.Post, verificationCode: true);
        Assert.AreEqual(classified ? RegistrationError.CodeNotDeliverable : (RegistrationError?)null, error.Error);
        Assert.AreEqual(classified ? new VerificationCodeDeliveryFailure(reason, permanent) : null, error.DeliveryFailure);
    }

    private const string OriginalSessionId = "aaabbbcccdddeee";
    private const string OriginalRegistrationNumber = "+18005550101";
    private const string OriginalRegistrationPassword = "encoded account password";
    private const string OriginalAccountId = "095be615-a8ad-4c33-8e9c-c7612fbf6c9f";
    private const string SessionUri = "/v1/verification/session";
    private const string AccountResponse = """
        {"uuid":"095be615-a8ad-4c33-8e9c-c7612fbf6c9f","number":"+18005550123",
         "pni":"06d9ee19-7126-49ad-b4cb-de1a4d42305a","usernameHash":"YWJjZGVmZ2hp",
         "usernameLinkHandle":"431ca581-2806-466f-a4a3-4492d3c9a64b","storageCapable":true,
         "entitlements":{"badges":[{"id":"badge-1","visible":true,"expirationSeconds":123456789}],
         "backup":{"backupLevel":555,"expirationSeconds":987654321}},"reregistration":true,
         "unknownFieldShouldBeIgnored":"Make sure that additional fields don't cause the response to be rejected."}
        """;
    private const string NoNumberWithNulls = """
        {"uuid":"095be615-a8ad-4c33-8e9c-c7612fbf6c9f","number":null,"pni":null,"usernameHash":null,
         "usernameLinkHandle":null,"authCredentialSalt":"c2FsdA==","storageCapable":false,
         "entitlements":{"badges":[]},"reregistration":false}
        """;
    private const string NoNumberWithOmissions = """
        {"uuid":"095be615-a8ad-4c33-8e9c-c7612fbf6c9f","authCredentialSalt":"c2FsdA=="}
        """;
    private const string AccountRequest = """
        {
          "accountAttributes": {
            "capabilities": {
              "can wear cape": true
            },
            "discoverableByPhoneNumber": true,
            "fetchesMessages": false,
            "name": "ZGV2aWNlIG5hbWUgcHJvdG8=",
            "pniRegistrationId": 456,
            "recoveryPassword": "cmVjb3Zlcnk=",
            "registrationId": 123,
            "registrationLock": "reg lock",
            "unidentifiedAccessKey": [
              117,
              110,
              105,
              100,
              101,
              110,
              116,
              105,
              102,
              105,
              101,
              100,
              32,
              107,
              101,
              121
            ],
            "unrestrictedUnidentifiedAccess": true
          },
          "aciIdentityKey": "BdU7n+od1NVw2+OBgHZ8I2RWymYz8QPxqgY357YT0lJ0",
          "pniIdentityKey": "BYUaOAA2JBxAXm0FEShgyoAvouVIKheoHGSCRtKXtR4T",
          "aciSignedPreKey": {
            "keyId": 1,
            "publicKey": "BQkeh2V1eV9fztQ/985a5lLbIeNFPGsexdO9I7HsQQZV",
            "signature": "c2lnbmF0dXJl"
          },
          "pniSignedPreKey": {
            "keyId": 1,
            "publicKey": "BeMJD5ri/FBr3/zaIzZ94XpgemAejHLtHgniY0LIx94s",
            "signature": "c2lnbmF0dXJl"
          },
          "pushToken": {
            "apnRegistrationId": "appleId"
          },
          "sessionId": "abc",
          "skipDeviceTransfer": true,
          "aciPqLastResortPreKey": {
            "keyId": 1,
            "publicKey": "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",
            "signature": "c2lnbmF0dXJl"
          },
          "pniPqLastResortPreKey": {
            "keyId": 1,
            "publicKey": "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",
            "signature": "c2lnbmF0dXJl"
          }
        }
        """;

    /// <summary>Checks each original session request, both challenge updates and the complete session reply.</summary>
    [TestMethod]
    public async Task OriginalRegistrationSessionRequests()
    {
        using var remote = new LocalSignalWebSocket();
        const string resumed = SessionUri + "/" + OriginalSessionId;
        const string created = """
            {"id":"fivesixseven","allowedToRequestCode":true,"verified":true,"requestedInformation":["pushChallenge","captcha"]}
            """;
        const string updated = """{"id":"aaabbbcccdddeee","allowedToRequestCode":true}""";
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await CheckRegistrationRequest(socket, token, "POST", SessionUri, ["content-type: application/json"],
                """{"number":"+18005550101","pushTokenType":"apn","pushToken":"someToken","mcc":"mcc","mnc":"mnc"}""", created);
            await CheckRegistrationRequest(socket, token, "GET", resumed, [], null, updated);
            await CheckRegistrationRequest(socket, token, "PATCH", resumed, ["content-type: application/json"],
                """{"captcha":"captcha"}""", updated);
            await CheckRegistrationRequest(socket, token, "PATCH", resumed, ["content-type: application/json"],
                """{"pushTokenType":"apn","pushToken":"token"}""", updated);
            await CheckRegistrationRequest(socket, token, "POST", resumed + "/code",
                ["content-type: application/json", "accept-language: tlh,qya"],
                """{"transport":"sms","client":"client name"}""", updated);
        });
        await using var registration = CreateRegistration(remote);
        RegistrationSession session = await registration.CreateSessionAsync(E164.Parse(OriginalRegistrationNumber),
            new RegistrationPushToken(RegistrationPushTokenType.Apn, "someToken"), "mcc", "mnc", remote.Token);
        Assert.AreEqual("fivesixseven", session.Id.Value);
        Assert.IsTrue(session.AllowedToRequestCode);
        Assert.IsTrue(session.Verified);
        Assert.IsNull(session.NextSms);
        Assert.IsNull(session.NextCall);
        Assert.IsNull(session.NextVerificationAttempt);
        CollectionAssert.AreEquivalent(new[] { "captcha", "pushChallenge" }, session.RequestedInformation.ToArray());
        await registration.ResumeSessionAsync(new RegistrationSessionId(OriginalSessionId), remote.Token);
        await registration.SubmitCaptchaAsync("captcha", remote.Token);
        await registration.RequestPushChallengeAsync(new RegistrationPushToken(RegistrationPushTokenType.Apn, "token"), remote.Token);
        await registration.RequestVerificationCodeAsync(VerificationTransport.Sms, "client name", "tlh,qya", remote.Token);
        await server;
    }

    /// <summary>Checks the original SVR2 credential tokens and matched result names over the chat transport.</summary>
    [TestMethod]
    public async Task OriginalRegistrationSvr2Credentials()
    {
        using var remote = new LocalSignalWebSocket();
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await CheckRegistrationRequest(socket, token, "POST", "/v2/svr/auth/check", ["content-type: application/json"],
                """{"number":"+18005550123","tokens":["user:pass1","user:pass2","user:pass3"]}""",
                """{"matches":{"property1":"match","property2":"match"}}""");
        });
        await using var registration = CreateRegistration(remote);
        var matches = await registration.CheckSvr2CredentialsAsync(E164.Parse("+18005550123"),
            ["user:pass1", "user:pass2", "user:pass3"], remote.Token);
        Assert.HasCount(2, matches);
        Assert.AreEqual(Svr2CredentialMatch.Match, matches["property1"]);
        Assert.AreEqual(Svr2CredentialMatch.Match, matches["property2"]);
        await server;
    }

    /// <summary>Checks the complete original account JSON and Basic credentials for each registration and recovery method.</summary>
    [TestMethod]
    [DataRow("golden")]
    [DataRow("fetches messages")]
    [DataRow("without PNI")]
    [DataRow("phone recovery")]
    [DataRow("one-time password")]
    [DataRow("receipt")]
    [DataRow("account recovery")]
    public async Task OriginalAccountRegistration(string scenario)
    {
        var expected = JsonNode.Parse(AccountRequest)!.AsObject();
        var attributes = expected["accountAttributes"]!.AsObject();
        var aciKeys = ReadReferenceRegistrationKeys(expected, "aci");
        var pni = new RegistrationPhoneIdentity(456, ReadReferenceRegistrationKeys(expected, "pni"));
        var number = E164.Parse(OriginalRegistrationNumber);
        var registrationAttributes = new RegistrationAccountAttributes(123, "unidentified key"u8.ToArray())
        {
            RecoveryPassword = "recovery"u8.ToArray(), Name = "device name proto"u8.ToArray(),
            RegistrationLock = "reg lock", UnrestrictedUnidentifiedAccess = true, DiscoverableByPhoneNumber = true,
            Capabilities = ["can wear cape"],
        };
        bool hasPni = scenario is not ("without PNI" or "receipt");
        bool push = scenario == "golden";
        uint? totp = scenario == "one-time password" ? 90210u : null;
        string username = OriginalRegistrationNumber;
        var method = AccountRegistrationMethod.FromSession(number, new RegistrationSessionId("abc"));
        if (!push)
        {
            attributes["fetchesMessages"] = true;
            expected.Remove("pushToken");
        }
        if (!hasPni)
        {
            attributes.Remove("pniRegistrationId");
            expected.Remove("pniIdentityKey");
            expected.Remove("pniSignedPreKey");
            expected.Remove("pniPqLastResortPreKey");
        }
        const string recovery = "cmVjb3Zlcnk=";
        switch (scenario)
        {
            case "phone recovery":
                method = AccountRegistrationMethod.RecoverPhoneNumber(number);
                expected.Remove("sessionId");
                expected["recoveryPassword"] = recovery;
                break;
            case "one-time password":
            case "account recovery":
                username = scenario == "one-time password" ? "11111111-1111-1111-1111-111111111111" : OriginalAccountId;
                method = AccountRegistrationMethod.RecoverAccount(new Aci(new Guid(username)));
                expected.Remove("sessionId");
                expected["recoveryPassword"] = recovery;
                if (totp is { } otp)
                    expected["totp"] = otp;
                break;
            case "receipt":
                username = "__no_number__";
                var presentation = CreateReferenceRegistrationReceipt();
                method = AccountRegistrationMethod.RedeemReceipt(presentation);
                expected.Remove("sessionId");
                expected["receiptCredentialPresentation"] = Convert.ToBase64String(presentation.Serialize());
                break;
        }
        string authorization = "authorization: Basic " +
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username}:{OriginalRegistrationPassword}"));
        string reply = scenario switch
        {
            "receipt" => NoNumberWithNulls,
            "account recovery" => NoNumberWithOmissions,
            _ => AccountResponse,
        };
        using var remote = new LocalSignalWebSocket();
        Task server = remote.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var actual = await ReceiveAsync(socket, token);
            Assert.AreEqual("POST", actual.Verb);
            Assert.AreEqual("/v1/registration", actual.Path);
            CollectionAssert.AreEquivalent(new[] { "content-type: application/json", authorization }, actual.Headers);
            Assert.IsTrue(actual.HasBody);
            var body = JsonNode.Parse(actual.Body.Span);
            Assert.IsTrue(JsonNode.DeepEquals(expected, body), body?.ToJsonString());
            await ReplyAsync(socket, actual.Id, 200, reply, token);
        });
        await using var registration = CreateRegistration(remote);
        RegistrationAccount result = await registration.RegisterAccountAsync(method, registrationAttributes, aciKeys,
            OriginalRegistrationPassword, hasPni ? pni : null, push ? new RegistrationPushToken(RegistrationPushTokenType.Apn, "appleId") : null,
            skipDeviceTransfer: true, oneTimePassword: totp, cancellationToken: remote.Token);
        Assert.AreEqual(new Guid(OriginalAccountId), result.Aci);
        if (scenario is "receipt" or "account recovery")
        {
            Assert.IsNull(result.Number);
            Assert.IsNull(result.Pni);
            Assert.IsNull(result.UsernameHash);
            Assert.IsNull(result.UsernameLinkHandle);
            Assert.IsFalse(result.StorageCapable);
            Assert.IsFalse(result.Reregistration);
            Assert.IsEmpty(result.Entitlements.Badges);
            Assert.IsNull(result.Entitlements.Backup);
            CollectionAssert.AreEqual("salt"u8.ToArray(), result.AuthCredentialSalt);
        }
        else
        {
            Assert.AreEqual("+18005550123", result.Number);
            Assert.AreEqual(new Guid("06d9ee19-7126-49ad-b4cb-de1a4d42305a"), result.Pni);
            CollectionAssert.AreEqual("abcdefghi"u8.ToArray(), result.UsernameHash);
            Assert.AreEqual(new Guid("431ca581-2806-466f-a4a3-4492d3c9a64b"), result.UsernameLinkHandle);
            Assert.IsTrue(result.StorageCapable);
            Assert.IsTrue(result.Reregistration);
            Assert.AreEqual(new RegistrationBadge("badge-1", true, 123456789), result.Entitlements.Badges.Single());
            Assert.AreEqual(new RegistrationBackupEntitlement(555, 987654321), result.Entitlements.Backup);
            Assert.IsNull(result.AuthCredentialSalt);
        }
        await server;
    }

    /// <summary>Checks each operation's exact service-specific error and retry statuses.</summary>
    [TestMethod]
    [DataRow("create")]
    [DataRow("resume")]
    [DataRow("update")]
    [DataRow("send code")]
    [DataRow("submit code")]
    [DataRow("check credentials")]
    public void OriginalRegistrationStatusMappings(string operation)
    {
        int[] expected = operation switch
        {
            "create" => [429],
            "resume" => [400, 404, 429],
            "update" => [403, 429],
            "send code" => [400, 404, 409, 418, 429, 440],
            "submit code" => [400, 404, 409, 429],
            "check credentials" => [422, 429],
            _ => throw new AssertFailedException("Unexpected registration operation."),
        };
        HttpMethod method = operation switch
        {
            "resume" => HttpMethod.Get,
            "update" => HttpMethod.Patch,
            "submit code" => HttpMethod.Put,
            _ => HttpMethod.Post,
        };
        int[] statuses = [400, 401, 403, 404, 409, 418, 422, 423, 429, 440, 441, 500];
        var actual = new List<int>();
        foreach (int status in statuses)
        {
            ChatResponse response = OriginalRegistrationError(status);
            RegistrationException error = operation == "check credentials" ? RegistrationErrors.ForSvr2Credentials(response)
                : RegistrationErrors.ForSession(response, null, method, operation is "send code" or "submit code");
            Assert.AreSame(response, error.Response);
            if (error.Kind is ChatFailureKind.ServiceSpecific or ChatFailureKind.RetryLater)
                actual.Add(error.Response.StatusCode);
            if (status == 429)
                Assert.AreEqual(30UL, error.RetryAfterSeconds);
            if (operation == "send code" && status == 440)
                Assert.AreEqual(new VerificationCodeDeliveryFailure("providerRejected", true), error.DeliveryFailure);
        }
        CollectionAssert.AreEqual(expected, actual);
    }

    /// <summary>Keeps the registration lock and duration when the original response omits credentials.</summary>
    [TestMethod]
    public void OriginalRegistrationLockWithoutCredentials()
    {
        var response = new ChatResponse(423, null, ["content-type: application/json"], """{"timeRemaining":1234}"""u8.ToArray());
        var error = RegistrationErrors.ForAccount(response, "sessionId");
        Assert.AreEqual(RegistrationError.RegistrationLock, error.Error);
        Assert.AreEqual(new RegistrationLockInfo(1234, null), error.RegistrationLock);
    }

    /// <summary>Checks all original account statuses over the four registration and recovery methods.</summary>
    [TestMethod]
    [DataRow("sessionId")]
    [DataRow("receiptCredentialPresentation")]
    [DataRow("phone recovery")]
    [DataRow("account recovery")]
    public void OriginalAccountStatusMappings(string method)
    {
        int[] expected = method is "sessionId" or "receiptCredentialPresentation"
            ? [400, 401, 403, 409, 423, 429, 441] : [400, 403, 409, 423, 429, 441];
        var actual = new List<int>();
        string field = method.EndsWith(" recovery", StringComparison.Ordinal) ? "recoveryPassword" : method;
        foreach (int status in new[] { 400, 401, 403, 404, 409, 423, 429, 441, 500 })
        {
            var response = OriginalRegistrationError(status);
            var error = RegistrationErrors.ForAccount(response, field);
            Assert.AreSame(response, error.Response);
            if (error.Kind is ChatFailureKind.ServiceSpecific or ChatFailureKind.RetryLater)
                actual.Add(error.Response.StatusCode);
            if (status == 401)
                Assert.AreEqual(method switch
                {
                    "sessionId" => RegistrationError.InvalidSession,
                    "receiptCredentialPresentation" => RegistrationError.InvalidReceipt,
                    _ => (RegistrationError?)null,
                }, error.Error);
            if (status == 423)
            {
                Assert.AreEqual(RegistrationError.RegistrationLock, error.Error);
                Assert.AreEqual(1234UL, error.RegistrationLock!.TimeRemainingMilliseconds);
                Assert.AreEqual("username", error.RegistrationLock.Svr2Credentials!.Username);
                Assert.AreEqual("password", error.RegistrationLock.Svr2Credentials.Password);
            }
            if (status == 429)
                Assert.AreEqual(30UL, error.RetryAfterSeconds);
        }
        CollectionAssert.AreEqual(expected, actual);
    }

    private static ChatResponse OriginalRegistrationError(int status) => status switch
    {
        423 => new ChatResponse(status, null, ["content-type: application/json"],
            """{"timeRemaining":1234,"svr2Credentials":{"username":"username","password":"password"}}"""u8.ToArray()),
        429 => new ChatResponse(status, null, ["retry-after: 30"], null),
        440 => new ChatResponse(status, null, ["content-type: application/json"],
            """{"reason":"providerRejected","permanentFailure":true}"""u8.ToArray()),
        _ => new ChatResponse(status, null, [], null),
    };

    private static RegistrationService CreateRegistration(LocalSignalWebSocket remote) =>
        new(token => ChatConnection.ConnectAsync(remote.Uri, new ChatConnectionOptions(),
            new SignalNetworkOptions { Tls = remote.Trust, UseDnsOverHttps = false, UseIpv6 = false }, token));

    private static async Task CheckRegistrationRequest(WebSocket socket, CancellationToken token, string verb, string path,
        string[] headers, string? body, string response)
    {
        var request = await ReceiveAsync(socket, token);
        Assert.AreEqual(verb, request.Verb);
        Assert.AreEqual(path, request.Path);
        CollectionAssert.AreEquivalent(headers, request.Headers);
        Assert.AreEqual(body is not null, request.HasBody);
        if (body is not null)
            CollectionAssert.AreEqual(Encoding.UTF8.GetBytes(body), request.Body.ToByteArray());
        await ReplyAsync(socket, request.Id, 200, response, token);
    }

    private static RegistrationKeys ReadReferenceRegistrationKeys(JsonObject expected, string prefix) =>
        new(PublicKey.Deserialize(Convert.FromBase64String(expected[prefix + "IdentityKey"]!.GetValue<string>())),
            ReadKey(expected[prefix + "SignedPreKey"]!), ReadKey(expected[prefix + "PqLastResortPreKey"]!));

    private static RegistrationPreKey ReadKey(JsonNode node) => new(node["keyId"]!.GetValue<uint>(),
        Convert.FromBase64String(node["publicKey"]!.GetValue<string>()), Convert.FromBase64String(node["signature"]!.GetValue<string>()));

    private static ReceiptCredentialPresentation CreateReferenceRegistrationReceipt()
    {
        byte[] randomness = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        var server = ServerSecretParams.Generate(randomness);
        var parameters = server.GetPublicParams();
        var context = ReceiptCredentialRequestContext.Create(randomness.AsSpan(0, 16), randomness);
        return context.Receive(parameters, context.Request.Issue(server, 86400, 6, randomness)).Present(parameters, randomness);
    }
}
