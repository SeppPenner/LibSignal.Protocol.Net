// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/message/MessageApi.kt
// and api/NetworkResultUtil.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Message;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks the individual, group and spam-report message endpoints.</summary>
[TestClass]
public sealed class MessageEndpointTests
{
    private const string Recipient = "12345678-1234-1234-1234-123456789012";

    /// <summary>Enumerates the managed message endpoints.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(MessageApi)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .Select(method => new object[] { method.Name });

    /// <summary>Checks the request, reply and each mapped status for an endpoint.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        using var unexpected = new LocalSignalWebSocket();
        bool group = endpoint == nameof(MessageApi.SendGroupMessageAsync);
        await using var authenticated = ServiceTransportTests.OpenChat(group ? unexpected : fake, true);
        await using var anonymous = ServiceTransportTests.OpenChat(group ? fake : unexpected, false);
        var token = fake.Token;
        var api = new MessageApi(authenticated, anonymous);
        var recipient = new Aci(Guid.Parse(Recipient)).ToServiceId();
        var devices = new[] { new ChatDeviceMessage(ChatEnvelopeType.DoubleRatchet, new DeviceId(2), 7, "abc"u8.ToArray()) };
        Scenario scenario = endpoint switch
        {
            nameof(MessageApi.SendMessageAsync) => new("PUT", $"/v1/messages/{Recipient}?story=false",
                $$"""{"destination":"{{Recipient}}","timestamp":123,"online":false,"urgent":true,"messages":[{"type":1,"destinationDeviceId":2,"destinationRegistrationId":7,"content":"YWJj"}]}""",
                new(200, """{"needsSync":true,"sentUnidentified":true}"""), async () => Assert.AreEqual(new SendMessageResponse(true, false),
                    await api.SendMessageAsync(recipient, 123, devices, false, cancellationToken: token)),
                [
                    new(401, Failure: MessageSendFailure.Unauthorized), new(404, Failure: MessageSendFailure.UnregisteredRecipient),
                    new(409, """{"missingDevices":[3],"extraDevices":[8]}""", MessageSendFailure.MismatchedDevices),
                    new(409, "{}", MessageSendFailure.MismatchedDevices),
                    new(410, """{"staleDevices":[2]}""", MessageSendFailure.StaleDevices),
                    new(410, "{}", MessageSendFailure.StaleDevices),
                    new(413, Failure: MessageSendFailure.RateLimited), new(429, Failure: MessageSendFailure.RateLimited),
                    new(428, """{"token":"challenge","options":["captcha","unknown","pushChallenge","captcha"]}""", MessageSendFailure.ProofRequired),
                    new(508, Failure: MessageSendFailure.ServerRejected), new(500)
                ]),
            nameof(MessageApi.SendGroupMessageAsync) => new("PUT",
                "/v1/messages/multi_recipient?ts=123&online=false&urgent=true&story=true", "abc",
                new(200, $$"""{"uuids404":["{{Recipient}}"]}"""), async () => Assert.AreEqual(recipient,
                    (await api.SendGroupMessageAsync("abc"u8.ToArray(), 123, SealedSendAuthorization.Story,
                        cancellationToken: token)).Single()),
                [
                    new(401), new(409, $$$"""[{"uuid":"{{{Recipient}}}","devices":{"missingDevices":[3],"extraDevices":[8]}}]"""),
                    new(410, $$$"""[{"uuid":"{{{Recipient}}}","devices":{"staleDevices":[2]}}]"""), new(429)
                ]),
            nameof(MessageApi.ReportSpamAsync) => new("POST", $"/v1/messages/report/{Recipient}/guid%2Fvalue",
                """{"token":"report"}""", new(204), () => api.ReportSpamAsync(recipient, "guid/value", "report", token),
                [new(400), new(404), new(429)]),
            _ => throw new AssertFailedException($"Missing message fixture for {endpoint}.")
        };

        Task server = fake.RunAsync(async (ssl, upgrade, serverToken) =>
        {
            if (group)
                Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            else
                StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
            foreach (Reply reply in new[] { scenario.Success }.Concat(scenario.Errors))
            {
                var message = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                Assert.AreEqual(scenario.Method, message.Verb);
                Assert.AreEqual(scenario.Path, message.Path);
                if (group)
                {
                    Assert.AreEqual("abc", message.Body.ToStringUtf8());
                    CollectionAssert.Contains(message.Headers, "content-type: application/vnd.signal-messenger.mrm");
                }
                else
                {
                    CollectionAssert.Contains(message.Headers, "content-type: application/json");
                    Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(scenario.Body), JsonNode.Parse(message.Body.Span)));
                }

                await ServiceTransportTests.ReplyAsync(peer, message, reply.Status, reply.Json, serverToken, "Retry-After: 6");
            }
        });

        await scenario.Invoke();
        foreach (Reply error in scenario.Errors)
        {
            if (group && error.Status is 409 or 410)
            {
                var rejected = await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(scenario.Invoke);
                var mismatch = rejected.Accounts.Single();
                Assert.AreEqual(recipient, mismatch.Account);
                Assert.AreEqual(new DeviceId(error.Status == 409 ? 3 : 2),
                    (error.Status == 409 ? mismatch.Missing : mismatch.Stale).Single());
            }
            else if (group)
            {
                var rejected = await Assert.ThrowsAsync<ChatResponseException>(scenario.Invoke);
                Assert.AreEqual((int)error.Status, rejected.Response.StatusCode);
            }
            else
            {
                var rejected = await Assert.ThrowsAsync<ServiceStatusException>(scenario.Invoke);
                Assert.AreEqual((int)error.Status, rejected.StatusCode);
                Assert.AreEqual(6L, rejected.RetryAfterSeconds);
                if (error.Failure is null)
                    Assert.AreEqual(typeof(ServiceStatusException), rejected.GetType());
                else
                {
                    var failure = (MessageStatusException)rejected;
                    Assert.AreEqual(recipient, failure.Recipient);
                    Assert.AreEqual(error.Failure.Value, failure.Failure);
                    if (error.Status == 409)
                    {
                        CollectionAssert.AreEqual(error.Json == "{}" ? [] : new[] { 3 }, failure.MismatchedDevices!.MissingDevices.ToArray());
                        CollectionAssert.AreEqual(error.Json == "{}" ? [] : new[] { 8 }, failure.MismatchedDevices.ExtraDevices.ToArray());
                    }
                    if (error.Status == 410)
                        CollectionAssert.AreEqual(error.Json == "{}" ? [] : new[] { 2 }, failure.StaleDevices!.StaleDevices.ToArray());
                    if (error.Status == 428)
                    {
                        Assert.AreEqual("challenge", failure.ProofRequired!.Token);
                        CollectionAssert.AreEqual(new[] { "captcha", "unknown", "pushChallenge", "captcha" },
                            failure.ProofRequired.Options!.ToArray());
                        Assert.IsTrue(failure.ProofRequired.RecognizedOptions.SetEquals(
                            [ProofChallengeOption.Captcha, ProofChallengeOption.PushChallenge]));
                    }
                }
            }
        }
        await server;
    }

    private sealed record Scenario(string Method, string Path, string Body, Reply Success, Func<Task> Invoke, Reply[] Errors);

    private sealed record Reply(uint Status, string? Json = null, MessageSendFailure? Failure = null);
}
