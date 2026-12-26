// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/storage/StorageServiceApi.kt,
// api/groupsv2/GroupsV2Api.java and internal/push/PushServiceSocket.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text.Json;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Storage;
using LibSignal.Service.Storage;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks every Groups v2 and storage service endpoint against a local server.</summary>
[TestClass]
public sealed class StorageEndpointTests
{
    private const string StorageAuth = "Basic c3RvcmU6a2V5";
    private const string TimestampHeader = "X-Signal-Timestamp: 1\r\n";

    /// <summary>Decodes both credential maps after the original seven-day credential request.</summary>
    [TestMethod]
    [DataRow("valid")]
    [DataRow("invalid group")]
    [DataRow("invalid call link")]
    public async Task LegacyCredentialMaps(string scenario)
    {
        using var remote = new LocalSignalWebSocket();
        using var client = ServiceApiTests.CreateHttpClient(remote);
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>());
        var groupIssuer = ServerSecretParams.Generate(new byte[32]);
        var callIssuer = GenericServerSecretParams.Generate(new byte[32]);
        var account = new Aci(Guid.Parse("12345678-1234-1234-1234-123456789012"));
        var number = new Pni(Guid.Parse("22345678-1234-1234-1234-123456789012"));
        byte[] group = AuthCredentialWithPniResponse.Issue(groupIssuer, account, number, 0, new byte[32]).Serialize();
        byte[] call = CallLinkAuthCredentialResponse.Issue(account, 86400, callIssuer, new byte[32]).Serialize();
        var api = new GroupsV2Service(new GroupsV2Api(chat, socket), new(groupIssuer.GetPublicParams()), 8);
        Task server = remote.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual("/v1/certificate/auth/group?redemptionStartSeconds=0&redemptionEndSeconds=604800&v101=true",
                request.Path);
            Assert.IsFalse(request.HasBody);
            var reply = new CredentialResponse(
                [new(scenario == "invalid group" ? [1] : group, 0)],
                [new(scenario == "invalid call link" ? [1] : call, 86400)]);
            await ServiceTransportTests.ReplyAsync(peer, request, 200,
                JsonSerializer.Serialize(reply, ServiceResponseMapper.JsonOptions), token);
        });
        var pending = api.GetCredentialMapsAsync(DateTimeOffset.UnixEpoch.AddHours(1), remote.Token);
        if (scenario == "valid")
        {
            var decoded = await pending;
            CollectionAssert.AreEqual(group, decoded.Groups[0].Serialize());
            CollectionAssert.AreEqual(call, decoded.CallLinks[86400].Serialize());
            Assert.AreEqual(1, decoded.Groups.Count);
            Assert.AreEqual(1, decoded.CallLinks.Count);
        }
        else
            Assert.AreEqual("The response contained an invalid group or call-link credential.",
                (await Assert.ThrowsExactlyAsync<MalformedServiceResponseException>(() => pending)).Message);
        await server;
    }

    /// <summary>Enumerates group and storage endpoint methods.</summary>
    public static IEnumerable<object[]> Endpoints => new[] { typeof(GroupsV2Api), typeof(StorageServiceApi) }
        .SelectMany(type => type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
        .Select(method => new object[] { method.Name });

    /// <summary>Checks the requests, success bodies and documented storage and group errors.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>(),
            () => new SignalCredentials("unused", "credentials"), "unused-agent");
        await using var chat = ServiceTransportTests.OpenChat(fake, true);
        var storage = new StorageServiceApi(chat, socket);
        var groups = new GroupsV2Api(chat, socket);
        var token = fake.Token;

        if (endpoint is nameof(StorageServiceApi.GetAuthAsync) or nameof(GroupsV2Api.GetCredentialsAsync))
        {
            bool auth = endpoint == nameof(StorageServiceApi.GetAuthAsync);
            Task server = fake.RunAsync(async (ssl, upgrade, serverToken) =>
            {
                StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
                using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
                int requests = auth ? 2 : 3;
                for (int index = 0; index < requests; index++)
                {
                    var request = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                    Assert.AreEqual("GET", request.Verb);
                    Assert.AreEqual(auth ? "/v1/storage/auth" :
                        "/v1/certificate/auth/group?redemptionStartSeconds=0&redemptionEndSeconds=604800&v101=true", request.Path);
                    Assert.IsFalse(request.HasBody);
                    await ServiceTransportTests.ReplyAsync(peer, request, index == requests - 1 ? 429u : 200u,
                        auth ? """{"username":"store","password":"key"}""" :
                            index == 0 ? """{"credentials":[{"credential":"AQ","redemptionTime":0}]}""" : "{}",
                        serverToken, "Retry-After: 6");
                }
            });
            if (auth)
            {
                Assert.AreEqual(StorageAuth, await storage.GetAuthAsync(token));
                var error = await Assert.ThrowsExactlyAsync<ServiceStatusException>(() => storage.GetAuthAsync(token));
                Assert.AreEqual(429, error.StatusCode);
            }
            else
            {
                var issued = await groups.GetCredentialsAsync(0, token);
                var first = issued.Credentials.Single();
                Assert.AreEqual(0UL, first.RedemptionTime);
                CollectionAssert.AreEqual(new byte[] { 1 }, first.Credential);
                Assert.IsEmpty(issued.CallLinkAuthCredentials);
                var omitted = await groups.GetCredentialsAsync(0, token);
                Assert.IsEmpty(omitted.Credentials);
                Assert.IsEmpty(omitted.CallLinkAuthCredentials);
                var error = await Assert.ThrowsExactlyAsync<ServiceStatusException>(() => groups.GetCredentialsAsync(0, token));
                Assert.AreEqual(429, error.StatusCode);
            }
            await server;
            return;
        }

        var issuer = ServerSecretParams.Generate(new byte[32]);
        var secret = GroupSecretParams.Generate(new byte[32]);
        var aci = new Aci(Guid.Parse("12345678-1234-1234-1234-123456789012"));
        var pni = new Pni(Guid.Parse("22345678-1234-1234-1234-123456789012"));
        var credential = AuthCredentialWithPniResponse.Issue(issuer, aci, pni, 0, new byte[32])
            .Receive(issuer.GetPublicParams(), aci, pni, 0);
        var groupAuth = new GroupsV2AuthorizationString(secret, credential.Present(issuer.GetPublicParams(), secret, new byte[32]));
        var group = new Group { Version = 23 };
        var manifest = new StorageManifest { Version = 30 };
        var read = new ReadOperation { ReadKey = { ByteString.CopyFromUtf8("record") } };
        var write = new WriteOperation { Manifest = manifest };
        var groupOk = new Reply(200, new GroupResponse { Group = group }.ToByteArray());
        var manifestOk = new Reply(200, manifest.ToByteArray());
        var patch = new GroupChange.Types.Actions { Version = 24 };
        Scenario scenario = endpoint switch
        {
            nameof(StorageServiceApi.GetManifestAsync) => new("GET", "/v1/storage/manifest", StorageAuth, null, manifestOk,
                async status => Assert.AreEqual(status == 404 ? (ulong?)null : 30,
                    (await storage.GetManifestAsync(StorageAuth, token))?.Version),
                [new(404), NoContent, .. StorageErrors], NullStatus: 404),
            nameof(StorageServiceApi.GetManifestIfDifferentAsync) => new("GET", "/v1/storage/manifest/version/29", StorageAuth, null, manifestOk,
                async status => Assert.AreEqual(status == 204 ? (ulong?)null : 30,
                    (await storage.GetManifestIfDifferentAsync(StorageAuth, 29, token))?.Version),
                [new(204), new(404, Storage: StorageFailure.NotFound), .. StorageErrors], NullStatus: 204),
            nameof(StorageServiceApi.ReadItemsAsync) => new("PUT", "/v1/storage/read", StorageAuth, read,
                new(200, new StorageItems { Items = { new StorageItem { Key = read.ReadKey[0] } } }.ToByteArray()),
                async _ => Assert.AreEqual(read.ReadKey[0], (await storage.ReadItemsAsync(StorageAuth, read, token)).Items.Single().Key),
                [NoContent, new(404, Storage: StorageFailure.NotFound), .. StorageErrors]),
            nameof(StorageServiceApi.WriteItemsAsync) => new("PUT", "/v1/storage?sendRemoteManifestOnConflict=false", StorageAuth, write, new(200),
                _ => storage.WriteItemsAsync(StorageAuth, write, token),
                [new(204), new(401), new(409, manifest.ToByteArray()), new(429), new(499)]),
            nameof(StorageServiceApi.PingAsync) => new("GET", "/ping", null, null, new(200), _ => storage.PingAsync(token),
                [NoContent, new(404, Storage: StorageFailure.NotFound), .. StorageErrors]),
            nameof(GroupsV2Api.CreateGroupAsync) => new("PUT", "/v2/groups/", groupAuth.Value, group, groupOk,
                async _ => Assert.AreEqual(23U, (await groups.CreateGroupAsync(group, groupAuth, token)).Group.Version),
                [new(409, Group: GroupFailure.GroupExists), MissingTimestamp, new(429, Storage: StorageFailure.RateLimited)]),
            nameof(GroupsV2Api.GetGroupAsync) => new("GET", "/v2/groups/", groupAuth.Value, null, groupOk,
                async _ => Assert.AreEqual(23U, (await groups.GetGroupAsync(groupAuth, token)).Group.Version), GroupGetErrors),
            nameof(GroupsV2Api.GetAvatarUploadFormAsync) => new("GET", "/v2/groups/avatar/form", groupAuth.Value, null,
                new(200, new AvatarUploadAttributes { Key = "avatar" }.ToByteArray()),
                async _ => Assert.AreEqual("avatar", (await groups.GetAvatarUploadFormAsync(groupAuth, token)).Key),
                [new(404, Storage: StorageFailure.NotFound), .. StorageErrors]),
            nameof(GroupsV2Api.PatchGroupAsync) => new("PATCH", "/v2/groups/?inviteLinkPassword=AQI", groupAuth.Value, patch,
                new(200, new GroupChangeResponse().ToByteArray()), async _ => Assert.IsNotNull(
                    await groups.PatchGroupAsync(patch, groupAuth, new byte[] { 1, 2 }, token)),
                [new(400, """{"message":"revision"}"""u8.ToArray(), Group: GroupFailure.PatchRejected),
                    new(423, Group: GroupFailure.Terminated), MissingTimestamp]),
            nameof(GroupsV2Api.GetHistoryAsync) => new("GET",
                "/v2/groups/logs/23?maxSupportedChangeEpoch=5&includeFirstState=true&includeLastState=false", groupAuth.Value, null,
                new(206, new GroupChanges().ToByteArray(), Headers: "Content-Range: versions 23-45/67\r\n"),
                async _ => Assert.AreEqual(46, (await groups.GetHistoryAsync(23, 5, true, 180, groupAuth, token)).NextRevision),
                GroupGetErrors, RequestHeader: "Cached-Send-Endorsements: 180"),
            nameof(GroupsV2Api.GetJoinedAtRevisionAsync) => new("GET", "/v2/groups/joined_at_version", groupAuth.Value, null,
                new(200, new Member { JoinedAtVersion = 15 }.ToByteArray()),
                async _ => Assert.AreEqual(15U, await groups.GetJoinedAtRevisionAsync(groupAuth, token)), GroupGetErrors),
            nameof(GroupsV2Api.GetJoinInfoAsync) => new("GET", "/v2/groups/join/AQI", groupAuth.Value, null,
                new(200, new GroupJoinInfo { Version = 23 }.ToByteArray()),
                async _ => Assert.AreEqual(23U, (await groups.GetJoinInfoAsync(groupAuth, new byte[] { 1, 2 }, token)).Version),
                [new(403, Group: GroupFailure.Forbidden, Headers: "X-Signal-Forbidden-Reason: revoked\r\n"),
                    new(403, Group: GroupFailure.Forbidden, Headers: "X-Signal-Forbidden-Reason: BaNnEd\r\n"),
                    new(403, Group: GroupFailure.Forbidden),
                    new(423, Group: GroupFailure.Terminated), MissingTimestamp]),
            nameof(GroupsV2Api.GetExternalCredentialAsync) => new("GET", "/v2/groups/token", groupAuth.Value, null,
                new(200, new ExternalGroupCredential { Token = "credential" }.ToByteArray()),
                async _ => Assert.AreEqual("credential", (await groups.GetExternalCredentialAsync(groupAuth, token)).Token),
                [new(404, Storage: StorageFailure.NotFound), .. StorageErrors]),
            _ => throw new AssertFailedException($"Missing storage fixture for {endpoint}.")
        };

        foreach (Reply reply in new[] { scenario.Success }.Concat(scenario.Errors))
        {
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, $"{scenario.Verb} {scenario.Path} HTTP/1.1\r\n");
                Assert.DoesNotContain("x-signal-agent:", head.ToLowerInvariant());
                if (scenario.Authorization is null)
                    Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                else
                    StringAssert.Contains(head, "Authorization: " + scenario.Authorization + "\r\n");
                if (scenario.RequestHeader is not null)
                    StringAssert.Contains(head, scenario.RequestHeader + "\r\n");
                if (scenario.Body is not null)
                    StringAssert.Contains(head, "Content-Type: application/x-protobuf\r\n");
                CollectionAssert.AreEqual(scenario.Body?.ToByteArray() ?? [], bytes);
                return (reply.Status, "Retry-After: 6\r\n" + (reply.Timestamp ? TimestampHeader : "") +
                    reply.Headers, reply.Body ?? []);
            });

            if (ReferenceEquals(reply, scenario.Success) || reply.Status == scenario.NullStatus)
                await scenario.Invoke(reply.Status);
            else
            {
                var error = await Assert.ThrowsAsync<ServiceStatusException>(() => scenario.Invoke(reply.Status));
                Assert.AreEqual(reply.Status, error.StatusCode);
                Assert.AreEqual(6L, error.RetryAfterSeconds);
                if (reply.Storage is { } storageFailure)
                {
                    Assert.AreEqual(storageFailure, ((StorageStatusException)error).Failure);
                    if (reply.Status == 409)
                        CollectionAssert.AreEqual(reply.Body, ((StorageStatusException)error).Manifest!.Value.ToArray());
                }
                else if (reply.Group is { } groupFailure)
                {
                    Assert.AreEqual(groupFailure, ((GroupStatusException)error).Failure);
                    if (groupFailure == GroupFailure.PatchRejected)
                        Assert.AreEqual("revision", ((GroupStatusException)error).ServerDetail);
                    if (groupFailure == GroupFailure.Forbidden)
                    {
                        var forbidden = (GroupStatusException)error;
                        string? detail = string.IsNullOrEmpty(reply.Headers) ? null : reply.Headers.Split(':', 2)[1].Trim();
                        Assert.AreEqual(detail, forbidden.ServerDetail);
                        Assert.AreEqual(detail == "BaNnEd", forbidden.IsBanned);
                    }
                }
                else
                    Assert.AreEqual(typeof(ServiceStatusException), error.GetType());
            }

            await server;
        }
    }

    private static readonly Reply NoContent = new(204, Storage: StorageFailure.NoContent);
    private static readonly Reply MissingTimestamp = new(400, Group: GroupFailure.MissingServerTimestamp, Timestamp: false);
    private static readonly Reply[] StorageErrors =
    [
        new(401, Storage: StorageFailure.Unauthorized), new(403, Storage: StorageFailure.Unauthorized),
        new(409, [1, 2, 3], Storage: StorageFailure.ManifestConflict), new(429, Storage: StorageFailure.RateLimited),
        new(499, Storage: StorageFailure.ClientExpired)
    ];
    private static readonly Reply[] GroupGetErrors =
    [
        new(403, Group: GroupFailure.NotInGroup), new(404, Group: GroupFailure.GroupNotFound),
        MissingTimestamp, new(429, Storage: StorageFailure.RateLimited)
    ];

    private sealed record Scenario(string Verb, string Path, string? Authorization, IMessage? Body, Reply Success,
        Func<int, Task> Invoke, Reply[] Errors, int? NullStatus = null, string? RequestHeader = null);

    private sealed record Reply(int Status, byte[]? Body = null, StorageFailure? Storage = null, GroupFailure? Group = null,
        string Headers = "", bool Timestamp = true);
}
