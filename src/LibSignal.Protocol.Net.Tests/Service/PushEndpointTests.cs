// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushServiceSocket.java,
// BackupV2AuthCheckResponse.kt and BackupV3AuthCheckResponse.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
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
        .Select(method => new object[] { method.Name });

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

    private sealed record Scenario(string Verb, string Path, string? Authorization, bool SignalAgent, Func<int, Task> Invoke,
        string? JsonRequest = null, string? RawRequest = null, string? ExtraHeader = null, string Response = "payload",
        string ExtraResponseHeaders = "");
}
