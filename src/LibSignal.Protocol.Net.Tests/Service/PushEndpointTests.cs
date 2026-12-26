// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushServiceSocket.java,
// BackupV2AuthCheckResponse.kt and BackupV3AuthCheckResponse.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks every raw and typed HTTP operation on the service socket.</summary>
[TestClass]
public sealed class PushEndpointTests
{
    /// <summary>Enumerates the managed PushServiceSocket endpoint methods.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(PushServiceSocket)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .Where(method => typeof(Task).IsAssignableFrom(method.ReturnType))
        .Select(method => new object[] { method.Name });

    /// <summary>Cancels an active socket request and uses the storage route for a subsequent connectivity check.</summary>
    [TestMethod]
    public async Task CancelsRequestsAndChecksStorage()
    {
        var handler = new BlockingRequestHandler();
        using var client = new HttpClient(handler) { BaseAddress = new Uri("https://signal.invalid/") };
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>(),
            () => new SignalCredentials("device", "secret"));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var request = socket.RequestAsync(HttpMethod.Get, "/wait", cancellationToken: timeout.Token);
        await handler.Entered.Task.WaitAsync(timeout.Token);
        socket.CancelInFlightRequests();
        await Assert.ThrowsAsync<OperationCanceledException>(() => request);
        Assert.IsFalse(timeout.IsCancellationRequested);
        await socket.PingStorageAsync(timeout.Token);
    }

    private sealed class BlockingRequestHandler : HttpMessageHandler
    {
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath == "/wait")
            {
                Entered.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            Assert.AreEqual("/ping", request.RequestUri.AbsolutePath);
            Assert.AreEqual(HttpMethod.Get, request.Method);
            Assert.IsNull(request.Headers.Authorization);
            return new(HttpStatusCode.NoContent);
        }
    }

    /// <summary>Verifies method, path, authentication, body and status for each operation on a local server.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [0] = client, [3] = client },
            () => new SignalCredentials("device", "secret"), "fixture");
        using var output = new MemoryStream();
        byte[] packId = [0x12, 0xab];
        var token = fake.Token;
        var signed = new Dictionary<string, string> { ["Authorization"] = "Basic signed" };
        var location = new UriBuilder(fake.Uri) { Scheme = "https", Path = "/calling" }.Uri;
        if (endpoint == nameof(PushServiceSocket.SendMessageAsync))
        {
            await CheckRestMessageAsync(fake, socket);
            return;
        }
        Scenario scenario = endpoint switch
        {
            nameof(PushServiceSocket.RequestAsync) => new("POST", "/raw?version=1", "Basic ZGV2aWNlOnNlY3JldA==", true,
                async status =>
                {
                    var response = await socket.RequestAsync(HttpMethod.Post, "/raw?version=1",
                        PushServiceSocket.JsonContent(new { query = "test" }), cancellationToken: token);
                    Assert.AreEqual(status, response.StatusCode);
                    Assert.AreEqual("payload", Encoding.UTF8.GetString(response.Body!.Value.Span));
                }, JsonRequest: """{"query":"test"}"""),
            nameof(PushServiceSocket.DownloadAttachmentAsync) => new("GET", "/attachments/cdn%2Fobject", "Basic signed", false,
                async _ =>
                {
                    await socket.DownloadAttachmentAsync(3, new SignalServiceAttachmentRemoteId.V4("cdn/object"), output,
                        100, headers: signed, cancellationToken: token);
                    Assert.AreEqual("payload", Encoding.UTF8.GetString(output.ToArray()));
                }),
            nameof(PushServiceSocket.DownloadStickerAsync) => new("GET", "/stickers/12ab/full/24", null, false,
                async _ => Assert.AreEqual("payload", Encoding.UTF8.GetString(await socket.DownloadStickerAsync(packId, 24, token)))),
            nameof(PushServiceSocket.DownloadStickerManifestAsync) => new("GET", "/stickers/12ab/manifest.proto", null, false,
                async _ => Assert.AreEqual("payload", Encoding.UTF8.GetString(await socket.DownloadStickerManifestAsync(packId, token)))),
            nameof(PushServiceSocket.DownloadProfileAvatarAsync) => new("GET", "/profile/avatar", null, false,
                async _ =>
                {
                    await socket.DownloadProfileAvatarAsync("profile/avatar", output, 100, cancellationToken: token);
                    Assert.AreEqual("payload", Encoding.UTF8.GetString(output.ToArray()));
                }),
            nameof(PushServiceSocket.DownloadBackupAsync) => new("GET", "/backups/dir/object", "Basic signed", false,
                async _ =>
                {
                    await socket.DownloadBackupAsync(3, "/backups/dir/object", signed, output, 100, cancellationToken: token);
                    Assert.AreEqual("payload", Encoding.UTF8.GetString(output.ToArray()));
                }),
            nameof(PushServiceSocket.DownloadBackupForwardSecrecyMetadataAsync) => new("GET", "/backups/dir/metadata", "Basic signed", false,
                async _ => Assert.AreEqual("payload", Encoding.UTF8.GetString(
                    await socket.DownloadBackupForwardSecrecyMetadataAsync(3, "/backups/dir/metadata", signed, 100, token)))),
            nameof(PushServiceSocket.DownloadAsync) => new("GET", "/file", "Basic signed", false,
                async _ =>
                {
                    await socket.DownloadAsync(3, "file", output, 100, headers: signed, cancellationToken: token);
                    Assert.AreEqual("payload", Encoding.UTF8.GetString(output.ToArray()));
                }),
            nameof(PushServiceSocket.GetLastModifiedAsync) => new("HEAD", "/object", "Basic signed", false,
                async _ => Assert.AreEqual(DateTimeOffset.UnixEpoch, await socket.GetLastModifiedAsync(3, "object", signed, token)),
                Response: "", ExtraResponseHeaders: "Last-Modified: Thu, 01 Jan 1970 00:00:00 GMT\r\n"),
            nameof(PushServiceSocket.MakeCallingRequestAsync) => new("PUT", "/calling", null, false,
                async status =>
                {
                    var result = (CallingResponse.Success)await socket.MakeCallingRequestAsync(1, location, HttpMethod.Put,
                        [new("X-Call", "id")], "opaque"u8.ToArray(), token);
                    Assert.AreEqual(1UL, result.RequestId);
                    Assert.AreEqual(status, result.StatusCode);
                    Assert.AreEqual("payload", result.Body.ToStringUtf8());
                }, RawRequest: "opaque", ExtraHeader: "X-Call: id"),
            nameof(PushServiceSocket.CheckSvr2AuthCredentialsAsync) => new("POST", "/v2/svr/auth/check", "Basic ZGV2aWNlOnNlY3JldA==", true,
                async _ =>
                {
                    var response = await socket.CheckSvr2AuthCredentialsAsync("+12025550123", ["a:b:c", "x:y"], token);
                    Assert.AreEqual("a", response.Match!.Username);
                    Assert.AreEqual("b:c", response.Match.Password);
                    CollectionAssert.AreEqual(new[] { "Basic eDp5" }, response.Invalid.ToArray());
                }, JsonRequest: """{"number":"+12025550123","tokens":["a:b:c","x:y"]}""",
                Response: """{"matches":{"a:b:c":"match","x:y":"invalid"}}"""),
            nameof(PushServiceSocket.CheckSvr3AuthCredentialsAsync) => new("POST", "/v3/backup/auth/check", "Basic ZGV2aWNlOnNlY3JldA==", true,
                async _ =>
                {
                    var response = await socket.CheckSvr3AuthCredentialsAsync("+12025550123", ["a:b:c", "x:y"], token);
                    Assert.AreEqual("a", response.Match!.Authorization.Username);
                    Assert.AreEqual("b:c", response.Match.Authorization.Password);
                    CollectionAssert.AreEqual(new byte[] { 1, 2 }, response.Match.ShareSet!.Value.ToArray());
                    CollectionAssert.AreEqual(new[] { "Basic eDp5" }, response.Invalid.ToArray());
                }, JsonRequest: """{"number":"+12025550123","tokens":["a:b:c","x:y"]}""",
                Response: """{"matches":{"a:b:c":{"status":"match","shareSet":"AQI="},"x:y":{"status":"invalid"}}}"""),
            _ => throw new AssertFailedException($"Missing HTTP fixture for {endpoint}.")
        };

        bool raw = endpoint is nameof(PushServiceSocket.RequestAsync) or nameof(PushServiceSocket.MakeCallingRequestAsync);
        int[] statuses = scenario.Verb == "GET" ? [200, 404, 416, 429] : [200, 404, 429];
        foreach (int status in statuses)
        {
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, $"{scenario.Verb} {scenario.Path} HTTP/1.1\r\n");
                if (scenario.Authorization is null)
                    Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                else
                    StringAssert.Contains(head, "Authorization: " + scenario.Authorization + "\r\n");
                if (scenario.SignalAgent)
                    StringAssert.Contains(head, "X-Signal-Agent: fixture\r\n");
                else
                    Assert.DoesNotContain("x-signal-agent:", head.ToLowerInvariant());
                if (scenario.ExtraHeader is not null)
                    StringAssert.Contains(head, scenario.ExtraHeader + "\r\n");
                if (scenario.JsonRequest is not null)
                {
                    StringAssert.Contains(head, "Content-Type: application/json\r\n");
                    Assert.IsTrue(JsonNode.DeepEquals(JsonNode.Parse(scenario.JsonRequest), JsonNode.Parse(bytes)));
                }
                else
                    Assert.AreEqual(scenario.RawRequest ?? "", Encoding.UTF8.GetString(bytes));

                return (status, "Retry-After: 6\r\n" + scenario.ExtraResponseHeaders, Encoding.UTF8.GetBytes(scenario.Response));
            });

            if (raw || status == 200)
                await scenario.Invoke(status);
            else if (status == 416)
            {
                var error = await Assert.ThrowsExactlyAsync<CdnRangeException>(() => scenario.Invoke(status));
                Assert.AreEqual(0L, error.Offset);
            }
            else
            {
                var error = await Assert.ThrowsExactlyAsync<ServiceStatusException>(() => scenario.Invoke(status));
                Assert.AreEqual(status, error.StatusCode);
                Assert.AreEqual(6L, error.RetryAfterSeconds);
            }

            await server;
        }
    }

    /// <summary>Preserves the method and request data on a temporary calling redirect.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task CallingRedirect(bool valid)
    {
        using var fake = new LocalSignalWebSocket();
        using var client = ServiceApiTests.CreateHttpClient(fake);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>());
        var address = new UriBuilder(fake.Uri) { Scheme = "https", Path = "/start" }.Uri;
        var exchange = RunAsync();
        var result = await socket.MakeCallingRequestAsync(15, address, HttpMethod.Post, [new("X-Call", "key")],
            new byte[] { 1, 2 }, fake.Token);
        if (valid)
            Assert.AreEqual(201, ((CallingResponse.Success)result).StatusCode);
        else
            Assert.IsInstanceOfType<IOException>(((CallingResponse.Error)result).Exception);
        Assert.AreEqual(15UL, result.RequestId);
        await exchange;

        async Task RunAsync()
        {
            await ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, "POST /start HTTP/1.1");
                CollectionAssert.AreEqual(new byte[] { 1, 2 }, bytes);
                return (307, valid ? "Location: /next\r\n" : "", []);
            });
            if (valid)
                await ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
                {
                    StringAssert.StartsWith(head, "POST /next HTTP/1.1");
                    StringAssert.Contains(head, "X-Call: key");
                    CollectionAssert.AreEqual(new byte[] { 1, 2 }, bytes);
                    return (201, "", []);
                });
        }
    }

    /// <summary>Returns a calling failure on a network timeout and propagates explicit caller cancellation.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task CallingTimeoutAndCancellation(bool cancel)
    {
        using var remote = new LocalSignalWebSocket();
        using var client = ServiceApiTests.CreateHttpClient(remote);
        if (!cancel)
            client.Timeout = TimeSpan.FromSeconds(2);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(remote.Token);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>());
        var request = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var address = new UriBuilder(remote.Uri) { Scheme = "https", Path = "/calling" }.Uri;
        Task server = remote.RunAsync(async (_, header, token) =>
        {
            Assert.StartsWith("GET /calling HTTP/1.1", header);
            request.TrySetResult();
            await finish.Task.WaitAsync(token);
        });
        var pending = socket.MakeCallingRequestAsync(33, address, HttpMethod.Get, cancellationToken: stop.Token);
        try
        {
            await request.Task.WaitAsync(remote.Token);
            if (cancel)
            {
                stop.Cancel();
                await Assert.ThrowsAsync<OperationCanceledException>(() => pending);
            }
            else
            {
                var result = Assert.IsInstanceOfType<CallingResponse.Error>(await pending);
                Assert.AreEqual(33UL, result.RequestId);
                Assert.AreEqual("The calling request timed out.", Assert.IsInstanceOfType<IOException>(result.Exception).Message);
                Assert.IsFalse(stop.IsCancellationRequested);
            }
        }
        finally
        {
            finish.TrySetResult();
        }
        await server;
    }

    private static async Task CheckRestMessageAsync(LocalSignalWebSocket fake, PushServiceSocket socket)
    {
        const string account = "12345678-1234-1234-1234-123456789012";
        var recipient = new Aci(Guid.Parse(account)).ToServiceId();
        var statusCases = new (int Status, string Body, MessageSendFailure? Failure)[]
        {
            (200, """{"needsSync":true}""", null),
            (202, """{"needsSync":true}""", null),
            (207, """{"needsSync":true}""", null),
            (401, "", MessageSendFailure.Unauthorized),
            (403, "", MessageSendFailure.Unauthorized),
            (404, "", MessageSendFailure.UnregisteredRecipient),
            (409, """{"missingDevices":[3],"extraDevices":[8]}""", MessageSendFailure.MismatchedDevices),
            (410, """{"staleDevices":[2]}""", MessageSendFailure.StaleDevices),
            (411, """{"current":5,"max":5}""", MessageSendFailure.DeviceLimitExceeded),
            (413, "", MessageSendFailure.RateLimited),
            (417, "", MessageSendFailure.ExpectationFailed),
            (423, """{"length":4,"timeRemaining":3000}""", MessageSendFailure.RegistrationLocked),
            (428, """{"token":"challenge","options":["captcha"]}""", MessageSendFailure.ProofRequired),
            (429, "", MessageSendFailure.RateLimited),
            (499, "", MessageSendFailure.ClientExpired),
            (508, "", MessageSendFailure.ServerRejected)
        };
        foreach (var reply in statusCases)
        {
            bool sealedSend = reply.Status == 202;
            int type = sealedSend ? 6 : 1;
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, requestBytes) =>
            {
                StringAssert.StartsWith(head, $"PUT /v1/messages/{account}?story=false HTTP/1.1");
                if (sealedSend)
                {
                    Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                    StringAssert.Contains(head.ToLowerInvariant(), "unidentified-access-key:");
                }
                else
                    StringAssert.Contains(head, "Authorization: Basic ZGV2aWNlOnNlY3JldA==");
                StringAssert.Contains(head, "X-Signal-Agent: fixture");
                StringAssert.Contains(head, "Content-Type: application/json");
                var json = JsonNode.Parse(requestBytes)!;
                Assert.AreEqual(account, json["destination"]!.GetValue<string>());
                Assert.AreEqual(42, json["timestamp"]!.GetValue<int>());
                Assert.AreEqual(type, json["messages"]![0]!["type"]!.GetValue<int>());
                Assert.AreEqual("AQID", json["messages"]![0]!["content"]!.GetValue<string>());
                return (reply.Status, "Retry-After: 6\r\n", Encoding.UTF8.GetBytes(reply.Body));
            });
            Task<SendMessageResponse> pending = socket.SendMessageAsync(recipient, 42,
                [new ChatDeviceMessage((ChatEnvelopeType)type, new DeviceId(2), 5, new byte[] { 1, 2, 3 })],
                false, sealedSend ? SealedSendAuthorization.Unrestricted : null, cancellationToken: fake.Token);
            if (reply.Failure is { } failure)
            {
                var error = await Assert.ThrowsExactlyAsync<MessageStatusException>(() => pending);
                Assert.AreEqual(failure, error.Failure);
                Assert.AreEqual(reply.Status, error.StatusCode);
                Assert.AreEqual(6L, error.RetryAfterSeconds);
                if (reply.Status == 411)
                    Assert.AreEqual(5, error.DeviceLimit!.Max);
                if (reply.Status == 423)
                    Assert.AreEqual(3000, error.RegistrationLock!.TimeRemaining);
            }
            else
                Assert.AreEqual(new SendMessageResponse(true, sealedSend), await pending);
            await server;
        }
    }

    private sealed record Scenario(string Verb, string Path, string? Authorization, bool SignalAgent, Func<int, Task> Invoke,
        string? JsonRequest = null, string? RawRequest = null, string? ExtraHeader = null, string Response = "payload",
        string ExtraResponseHeaders = "");
}
