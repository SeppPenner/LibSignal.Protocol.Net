// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/network/src/main/java/org/signal/network/api/ArchiveApiV2.kt (Signal-Android v8.40.2).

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
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Archive;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks archive service WebSocket and CDN requests.</summary>
[TestClass]
public sealed class ArchiveEndpointTests
{
    /// <summary>Enumerates the non-gRPC archive methods.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(ArchiveApi)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .Where(method => SignalGrpcServiceTests.ArchiveChatMethods.Contains(method.Name)).Select(method => new object[] { method.Name });

    /// <summary>Checks each archive path, its authorization, its body and its response mapping.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        using var unused = new LocalSignalWebSocket();
        bool media = endpoint == nameof(ArchiveApi.ListMediaPageAsync);
        await using var authenticated = ServiceTransportTests.OpenChat(media ? unused : fake, true);
        await using var anonymous = ServiceTransportTests.OpenChat(media ? fake : unused, false);
        using HttpClient http = ServiceApiTests.CreateHttpClient(fake);
        using var grpc = new SignalGrpcClient(http.BaseAddress!, http, new Dictionary<string, string>(),
            ServiceTransportTests.NetworkOptions(fake), ownsTransport: false);
        var socket = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient> { [3] = http });
        var api = new ArchiveApi(authenticated, grpc, socket);
        var token = fake.Token;
        if (endpoint == nameof(ArchiveApi.DownloadMessageBackupAsync))
        {
            foreach (int status in new[] { 200, 404, 416 })
            {
                Task cdn = ServiceApiTests.RunHttpAsync(fake, (head, requestBody) =>
                {
                    StringAssert.StartsWith(head, "GET /backups/dir%2Fname/backup%2B1 HTTP/1.1");
                    StringAssert.Contains(head, "Authorization: Basic archive");
                    Assert.HasCount(0, requestBody);
                    return (status, "", "content"u8.ToArray());
                });
                using var output = new MemoryStream();
                Task download = api.DownloadMessageBackupAsync(new MessageBackupInfo("dir/name", 3, "backup+1"),
                    new Dictionary<string, string> { ["Authorization"] = "Basic archive" }, output, 100, cancellationToken: token);
                if (status == 200)
                {
                    await download;
                    Assert.AreEqual("content", Encoding.UTF8.GetString(output.ToArray()));
                }
                else
                {
                    var error = await Assert.ThrowsAsync<ServiceStatusException>(() => download);
                    Assert.AreEqual(status, error.StatusCode);
                }
                await cdn;
            }
            return;
        }

        const ulong redemption = 1771545600;
        var aci = new Aci(Guid.Parse("12345678-1234-1234-1234-123456789012"));
        var key = new BackupKey(new byte[32]);
        GenericServerSecretParams issuer = GenericServerSecretParams.Generate(new byte[32], CredentialMode.Legacy);
        var context = BackupAuthCredentialRequestContext.Create(key, aci);
        var issue = context.Request.Issue(issuer, redemption, BackupLevel.Paid, BackupCredentialType.Media, new byte[32]);
        var signer = key.DeriveEcKey(aci);
        var authorization = new ArchiveServiceAccess(new ArchiveServiceCredential(issue.Serialize(), redemption), key,
            BackupCredentialType.Media).Authenticate(aci, issuer.GetPublicParams());

        Case scenario = endpoint switch
        {
            nameof(ArchiveApi.ReserveBackupIdsAsync) => new("PUT", "/v1/archives/backupid", null,
                () => api.ReserveBackupIdsAsync(aci, key, key, token), 204,
                [new(400, ArchiveFailure.InvalidCredential), new(401, ArchiveFailure.Unauthorized), new(429, ArchiveFailure.RateLimited)]),
            nameof(ArchiveApi.GetCredentialsAsync) => new("GET", "/v1/archives/auth?redemptionStartSeconds=0&redemptionEndSeconds=604800",
                """{"credentials":{"messages":[{"credential":"AQ","redemptionTime":0}],"media":[]}}""",
                async () => CollectionAssert.AreEqual(new byte[] { 1 },
                    (await api.GetCredentialsAsync(DateTimeOffset.UnixEpoch, token)).Messages.Single().Credential.ToArray()), 200,
                [new(400, ArchiveFailure.InvalidRedemptionTimes), new(401, ArchiveFailure.Unauthorized),
                    new(404, ArchiveFailure.BackupIdNotFound), new(429, ArchiveFailure.RateLimited)]),
            nameof(ArchiveApi.GetRotationLimitAsync) => new("GET", "/v1/archives/backupid/limits",
                """{"hasPermitsRemaining":false,"retryAfterSeconds":42}""",
                async () => Assert.AreEqual(new BackupIdRotationLimit(false, 42), await api.GetRotationLimitAsync(token)), 200,
                [new(403, ArchiveFailure.Forbidden)]),
            nameof(ArchiveApi.ListMediaPageAsync) => new("GET", "/v1/archives/media?limit=3&cursor=next%2Fpage",
                """{"storedMediaObjects":[{"cdn":3,"mediaId":"media","objectLength":123}],"cursor":"more"}""",
                async () => Assert.AreEqual(new ArchiveMediaObject(3, "media", 123),
                    (await api.ListMediaPageAsync(anonymous, authorization, 3, "next/page", token)).StoredMediaObjects!.Single()), 200,
                [new(400, ArchiveFailure.InvalidRequest), new(401, ArchiveFailure.Unauthorized),
                    new(403, ArchiveFailure.Forbidden), new(429, ArchiveFailure.RateLimited)]),
            _ => throw new AssertFailedException($"Missing archive chat fixture for {endpoint}.")
        };

        Task server = fake.RunAsync(async (ssl, upgrade, serverToken) =>
        {
            if (media)
                Assert.DoesNotContain("authorization:", upgrade.ToLowerInvariant());
            else
                StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
            foreach (uint status in new[] { scenario.Success }.Concat(scenario.Failures.Select(reply => reply.Status)))
            {
                var request = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                Assert.AreEqual(scenario.Method, request.Verb);
                Assert.AreEqual(scenario.Path, request.Path);
                if (media)
                {
                    byte[] proof = ReadHeader("X-Signal-ZK-Auth: ");
                    byte[] signature = ReadHeader("X-Signal-ZK-Auth-Signature: ");
                    Assert.IsTrue(signer.GetPublicKey().VerifySignature(proof, signature));
                    Assert.IsTrue(BackupAuthCredentialPresentation.Deserialize(proof).Verify(issuer, redemption));
                }
                if (scenario.Method == "PUT")
                {
                    CollectionAssert.Contains(request.Headers, "content-type: application/json");
                    var payload = JsonNode.Parse(request.Body.Span)!;
                    string encoded = Convert.ToBase64String(context.Request.Serialize());
                    Assert.AreEqual(encoded, payload["messagesBackupAuthCredentialRequest"]!.GetValue<string>());
                    Assert.AreEqual(encoded, payload["mediaBackupAuthCredentialRequest"]!.GetValue<string>());
                }
                else
                    Assert.IsFalse(request.HasBody);

                await ServiceTransportTests.ReplyAsync(peer, request, status, status == scenario.Success ? scenario.Json : null,
                    serverToken, "Retry-After: 6");

                byte[] ReadHeader(string name) => Convert.FromBase64String(request.Headers.Single(header =>
                    header.StartsWith(name, StringComparison.Ordinal))[name.Length..]);
            }
        });

        await scenario.Invoke();
        foreach (var reply in scenario.Failures)
        {
            var error = await Assert.ThrowsExactlyAsync<ArchiveStatusException>(scenario.Invoke);
            Assert.AreEqual((int)reply.Status, error.StatusCode);
            Assert.AreEqual(reply.Failure, error.Failure);
            Assert.AreEqual(6L, error.RetryAfterSeconds);
        }
        await server;
    }

    private sealed record Case(string Method, string Path, string? Json, Func<Task> Invoke, uint Success, Reply[] Failures);
    private sealed record Reply(uint Status, ArchiveFailure Failure);
}
