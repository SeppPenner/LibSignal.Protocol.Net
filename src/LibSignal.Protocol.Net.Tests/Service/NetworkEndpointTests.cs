// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/network/src/main/java/org/signal/network/api/{CallingApi,ProvisioningApi,RateLimitChallengeApi,
// RemoteConfigApi,UsernameApi}.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Calling;
using LibSignal.Service.Crypto;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto.Calls;
using LibSignal.Service.Proto.Registration;
using LibSignal.Service.Provisioning;
using LibSignal.Service.Registration;
using LibSignal.Usernames;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks the chat and HTTP endpoints shipped in Signal-Android's network module.</summary>
[TestClass]
public sealed class NetworkEndpointTests
{
    private const string AccountId = "12345678-1234-1234-1234-123456789012";
    private const string LinkId = "22345678-1234-1234-1234-123456789012";
    private const string ConfigHeader = "If-None-Match: \"old\"";

    /// <summary>Enumerates calling, provisioning, challenge, config and username endpoints.</summary>
    public static IEnumerable<object[]> Endpoints =>
        new[] { typeof(CallingApi), typeof(ProvisioningApi), typeof(RateLimitChallengeApi), typeof(RemoteConfigApi), typeof(UsernameApi) }
        .SelectMany(type => type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
        .Select(method => new object[] { method.Name });

    /// <summary>Checks request shape, authorization and response handling for each endpoint.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        using var unused = new LocalSignalWebSocket();
        bool useAnonymous = endpoint is nameof(CallingApi.SubmitCallQualitySurveyAsync) or nameof(ProvisioningApi.WaitForRestoreMethodAsync)
            or nameof(UsernameApi.GetAciByUsernameAsync) or nameof(UsernameApi.GetDecryptedUsernameFromLinkAsync);
        await using var authenticated = ServiceTransportTests.OpenChat(useAnonymous ? unused : fake, true);
        await using var anonymous = ServiceTransportTests.OpenChat(useAnonymous ? fake : unused, false);
        using var http = ServiceApiTests.CreateHttpClient(fake);
        var push = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient>());
        var calling = new CallingApi(authenticated, anonymous, push);
        var challenge = new RateLimitChallengeApi(authenticated);
        var provisioning = new ProvisioningApi(authenticated, anonymous);
        var usernames = new UsernameApi(anonymous);
        DateTimeOffset receiveTime = DateTimeOffset.FromUnixTimeMilliseconds(3000);
        var config = new RemoteConfigApi(authenticated, new FakeTimeProvider(receiveTime));
        var token = fake.Token;
        if (endpoint == nameof(CallingApi.MakeCallingRequestAsync))
        {
            Task httpServer = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, "POST /calling HTTP/1.1");
                StringAssert.Contains(head, "X-Call: identifier");
                Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                CollectionAssert.AreEqual(new byte[] { 1, 2 }, bytes);
                return (503, "", [3, 4]);
            });
            var reply = await calling.MakeCallingRequestAsync(1, new Uri(http.BaseAddress!, "calling"), HttpMethod.Post,
                [new("X-Call", "identifier")], new byte[] { 1, 2 }, token);
            Assert.AreEqual(new CallingResponse.Success(1, 503, ByteString.CopyFrom([3, 4])), reply);
            await httpServer;
            return;
        }

        var survey = new SubmitCallQualitySurveyRequest
        {
            UserSatisfied = true, StartTimestamp = 1700000000000000L, EndTimestamp = 1700000001000000L,
            AudioRecvJitterMedian = 0, CallType = "direct_voice", CallQualityIssues = { "delay" }
        };
        var credential = CreateCallLinkCredentialRequestContext.Create("room"u8, new byte[32]).Request;
        var aci = new Aci(Guid.Parse(AccountId));
        var issuer = GenericServerSecretParams.Generate(new byte[32], CredentialMode.Legacy);
        var response = credential.Issue(aci, 86400, issuer, new byte[32]);
        var secondary = SecondaryProvisioningCipher.Generate();
        var rereg = new RegistrationProvisionMessage { Aci = ByteString.CopyFrom(aci.Uuid.ToByteArray(bigEndian: true)) };
        var username = Username.Parse("test.123");
        var link = UsernameLink.Create("test.123", new byte[32], new byte[16]);

        Scenario scenario = endpoint switch
        {
            nameof(CallingApi.SubmitCallQualitySurveyAsync) => new("PUT", "/v1/call_quality_survey",
                [new(204), new(422), new(429)], _ => calling.SubmitCallQualitySurveyAsync(survey, token),
                Body: survey.ToByteArray(), Header: "Content-Type: application/octet-stream", Success: [204]),
            nameof(CallingApi.GetTurnServerInfoAsync) => new("GET", "/v2/calling/relays",
                [new(200, """{"relays":[{"username":"relay","password":"key","urlsWithIps":["turn:192.0.2.1:3478"],"ttl":600}]}"""),
                    new(400), new(422), new(429)],
                async _ => Assert.AreEqual("turn:192.0.2.1:3478", (await calling.GetTurnServerInfoAsync(token)).Single().UrlsWithIps!.Single())),
            nameof(CallingApi.CreateCallLinkCredentialAsync) => new("POST", "/v1/call-link/create-auth?v101=true",
                [new(200, $$"""{"credential":"{{Convert.ToBase64String(response.Serialize())}}"}"""), new(400), new(422), new(429)],
                async _ => CollectionAssert.AreEqual(response.Serialize(),
                    (await calling.CreateCallLinkCredentialAsync(credential, token)).Serialize()),
                Json: $$"""{"createCallLinkCredentialRequest":"{{Convert.ToBase64String(credential.Serialize())}}"}"""),
            nameof(RateLimitChallengeApi.RequestPushChallengeAsync) => new("POST", "/v1/challenge/push",
                [new(200), new(404), new(413), new(429)], _ => challenge.RequestPushChallengeAsync(token)),
            nameof(RateLimitChallengeApi.SubmitPushChallengeAsync) => new("PUT", "/v1/challenge",
                [new(200), new(428), new(429)], _ => challenge.SubmitPushChallengeAsync("push", token),
                Json: """{"challenge":"push","type":"rateLimitPushChallenge"}"""),
            nameof(RateLimitChallengeApi.SubmitCaptchaChallengeAsync) => new("PUT", "/v1/challenge",
                [new(200), new(428), new(429)], _ => challenge.SubmitCaptchaChallengeAsync("challenge", "captcha", token),
                Json: """{"type":"captcha","token":"challenge","captcha":"captcha"}"""),
            nameof(ProvisioningApi.SendReregistrationMessageAsync) => new("PUT", "/v1/provisioning/device+id%2B1",
                [new(204), new(400), new(404)], _ => provisioning.SendReregistrationMessageAsync("device id+1", secondary.GetPublicKey(), rereg, token),
                Validate: json => Assert.AreEqual(rereg,
                    secondary.DecryptRegistrationProvisionEnvelope(Convert.FromBase64String(json["body"]!.GetValue<string>()))),
                Success: [204]),
            nameof(ProvisioningApi.WaitForRestoreMethodAsync) => new("GET", "/v1/devices/restore_account/token+1?timeout=45",
                [new(200, """{"method":"DEVICE_TRANSFER"}"""), new(201, "{}"), new(204), new(400), new(429)],
                async status => Assert.AreEqual(status == 200 ? RestoreMethod.DeviceTransfer : RestoreMethod.Decline,
                    await provisioning.WaitForRestoreMethodAsync("token 1", 45, token)), Success: [200, 201]),
            nameof(RemoteConfigApi.GetRemoteConfigAsync) => new("GET", "/v2/config",
                [new(200, """{"config":{"feature":"TRUE","threshold":"123"}}""", ["X-Signal-Timestamp: 2500", "etag: \"new\""]),
                    new(304), new(401)],
                async status =>
                {
                    var configuration = await config.GetRemoteConfigAsync("\"old\"", token);
                    if (status == 304)
                        Assert.AreEqual(new RemoteConfigResult.NotModified(3000), configuration);
                    else
                    {
                        var update = (RemoteConfigResult.Updated)configuration;
                        Assert.AreEqual(2500L, update.ServerEpochTimeMilliseconds);
                        Assert.AreEqual("\"new\"", update.ETag);
                        Assert.AreEqual(new RemoteConfigValue(null, true), update.Config["feature"]);
                        Assert.AreEqual(new RemoteConfigValue("123", null), update.Config["threshold"]);
                    }
                }, Header: ConfigHeader, Success: [200, 304]),
            nameof(UsernameApi.GetAciByUsernameAsync) => new("GET", "/v1/accounts/username_hash/" + PushServiceSocket.Base64Url(username.Hash()),
                [new(200, $$"""{"uuid":"{{AccountId}}"}"""), new(404), new(429)],
                async status => Assert.AreEqual(status == 200 ? aci : (Aci?)null, await usernames.GetAciByUsernameAsync(username, token)),
                Success: [200, 404], ChatErrors: true),
            nameof(UsernameApi.GetDecryptedUsernameFromLinkAsync) => new("GET", $"/v1/accounts/username_link/{LinkId}",
                [new(200, $$"""{"usernameLinkEncryptedValue":"{{PushServiceSocket.Base64Url(link.GetEncryptedUsername())}}"}"""),
                    new(404), new(429)],
                async status => Assert.AreEqual(status == 200 ? username.ToString() : null,
                    (await usernames.GetDecryptedUsernameFromLinkAsync(Guid.Parse(LinkId), link.GetEntropy(), token))?.ToString()),
                Success: [200, 404], ChatErrors: true),
            _ => throw new AssertFailedException($"Missing Android network fixture for {endpoint}.")
        };

        Task server = fake.RunAsync(async (ssl, upgrade, serverToken) =>
        {
            if (useAnonymous)
                Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            else
                StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
            foreach (Reply reply in scenario.Replies)
            {
                var message = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                Assert.AreEqual(scenario.Method, message.Verb);
                Assert.AreEqual(scenario.Path, message.Path);
                if (scenario.Header is not null)
                    CollectionAssert.Contains(message.Headers, scenario.Header);
                bool hasBody = scenario.Body is not null || scenario.Json is not null || scenario.Validate is not null;
                Assert.AreEqual(hasBody, message.HasBody);
                if (scenario.Body is not null)
                    CollectionAssert.AreEqual(scenario.Body, message.Body.ToByteArray());
                if (scenario.Json is not null || scenario.Validate is not null)
                {
                    CollectionAssert.Contains(message.Headers, "content-type: application/json");
                    var json = JsonNode.Parse(message.Body.Span)!;
                    if (scenario.Json is not null)
                        Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(scenario.Json), json));
                    scenario.Validate?.Invoke(json);
                }
                await ServiceTransportTests.ReplyAsync(peer, message, reply.Status, reply.Json, serverToken,
                    ["Retry-After: 6", .. reply.Headers ?? []]);
            }
        });

        foreach (Reply reply in scenario.Replies)
        {
            if (scenario.Success?.Contains(reply.Status) ?? reply.Status == 200)
                await scenario.Invoke(reply.Status);
            else if (scenario.ChatErrors)
            {
                var error = await Assert.ThrowsExactlyAsync<ChatResponseException>(() => scenario.Invoke(reply.Status));
                Assert.AreEqual((int)reply.Status, error.Response.StatusCode);
                Assert.AreEqual(6UL, error.RetryAfterSeconds);
            }
            else
            {
                var error = await Assert.ThrowsAsync<ServiceStatusException>(() => scenario.Invoke(reply.Status));
                Assert.AreEqual((int)reply.Status, error.StatusCode);
                Assert.AreEqual(6L, error.RetryAfterSeconds);
                if (endpoint == nameof(RemoteConfigApi.GetRemoteConfigAsync))
                    Assert.AreEqual(LegacyServiceFailure.Unauthorized, ((LegacyServiceStatusException)error).Failure);
            }
        }
        await server;
    }

    private sealed record Scenario(string Method, string Path, Reply[] Replies, Func<uint, Task> Invoke,
        string? Json = null, byte[]? Body = null, string? Header = null, uint[]? Success = null, Action<JsonNode>? Validate = null,
        bool ChatErrors = false);

    private sealed record Reply(uint Status, string? Json = null, string[]? Headers = null);
}
