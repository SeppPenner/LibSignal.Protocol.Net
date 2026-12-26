// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/network/src/main/java/org/signal/network/api/CdnApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Proto.Groups;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks CDN upload requests and endpoint errors against local HTTPS.</summary>
[TestClass]
public sealed class CdnEndpointTests
{
    /// <summary>Resolves relative upload and resume paths on the configured HTTPS CDN.</summary>
    [TestMethod]
    [DataRow(2u)]
    [DataRow(3u)]
    public async Task RelativeUploadLocations(uint cdn)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var uploads = new CdnUploads(new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [cdn] = client }));
        var form = new ChatUploadForm(cdn, "object key", new Dictionary<string, string>(),
            new Uri("location?query=1", UriKind.Relative));
        Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
        {
            StringAssert.StartsWith(head, "POST /location?query=1 HTTP/1.1\r\n");
            StringAssert.Contains(head, $"Host: localhost:{fake.Uri.Port}\r\n");
            CollectionAssert.AreEqual(cdn == 3 ? new byte[] { 42 } : [], bytes);
            return (201, cdn == 3 ? "Upload-Offset: 1\r\n" : "Location: /resumable\r\n", []);
        });
        if (cdn == 3)
        {
            Uri resume = CdnUploads.GetTusResumeLocation(form);
            Assert.AreEqual(new Uri("location/object%20key?query=1", UriKind.Relative), resume);
            Assert.AreEqual(new Uri(client.BaseAddress!, "location/object%20key?query=1"), uploads.ResolveLocation(cdn, resume));
            using var ciphertext = new MemoryStream([42]);
            Assert.AreEqual(1L, await uploads.CreateWithDataAsync(form, ciphertext, 1, 1, cancellationToken: fake.Token));
        }
        else
            Assert.AreEqual(new Uri(client.BaseAddress!, "/resumable"), await uploads.CreateAsync(form, cancellationToken: fake.Token));
        await server;
    }

    /// <summary>Rejects a CDN 2 range that rolls back previously confirmed bytes.</summary>
    [TestMethod]
    public async Task Cdn2RejectsOffsetBelowConfirmedOffset()
    {
        using var remote = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(remote);
        var uploads = new CdnUploads(new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [2] = client }));
        using var data = new MemoryStream([6, 7]);
        Task server = ServiceApiTests.RunHttpAsync(remote, (head, bytes) =>
        {
            StringAssert.Contains(head, "Content-Range: bytes 5-6/8");
            CollectionAssert.AreEqual(new byte[] { 6, 7 }, bytes);
            return (308, "Range: bytes=0-3\r\n", []);
        });
        await Assert.ThrowsExactlyAsync<MalformedServiceResponseException>(() => uploads.WriteAsync(2,
            new Uri(client.BaseAddress!, "upload"), data, 5, 2, 8, cancellationToken: remote.Token));
        await server;
    }

    /// <summary>Enumerates instance upload methods and their supported CDN versions.</summary>
    public static IEnumerable<object[]> Endpoints => typeof(CdnUploads)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .SelectMany(method => method.Name switch
        {
            nameof(CdnUploads.UploadAvatarAsync) => new[] { new object[] { method.Name, 0 } },
            nameof(CdnUploads.CreateWithDataAsync) => new[] { new object[] { method.Name, 3 } },
            _ => new[] { new object[] { method.Name, 2 }, new object[] { method.Name, 3 } }
        });

    /// <summary>Checks the successful transfer and all CDN error mappings.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint, int cdn)
    {
        using var fake = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(fake);
        var socket = new PushServiceSocket(client, client, new Dictionary<uint, HttpClient> { [(uint)cdn] = client });
        var uploads = new CdnUploads(socket);
        bool tus = cdn == 3;
        var location = new Uri(tus ? "http://unused.invalid/signed?q=1" : "https://unused.invalid/signed?q=1");
        var headers = new Dictionary<string, string> { ["Authorization"] = "Basic signed" };
        var form = new ChatUploadForm((uint)cdn, "object", headers, location);
        var avatar = new AvatarUploadAttributes
        {
            Acl = "private", Key = "avatar", Policy = "policy", Algorithm = "algorithm",
            Credential = "credential", Date = "date", Signature = "signature"
        };
        var token = fake.Token;
        byte[] ciphertext = "encrypted"u8.ToArray();
        using var stream = new MemoryStream(ciphertext);
        Scenario scenario = endpoint switch
        {
            nameof(CdnUploads.CreateWithDataAsync) => new("POST", "/signed?q=1", true,
                ["Tus-Resumable: 1.0.0", "Upload-Length: 14", "x-signal-checksum-sha256: checksum",
                    "Content-Type: application/offset+octet-stream"], ciphertext, 201, "Upload-Offset: 9\r\n",
                async () => Assert.AreEqual(9L, await uploads.CreateWithDataAsync(form, stream, 9, 14, "checksum", token))),
            nameof(CdnUploads.CreateAsync) => new("POST", "/signed?q=1", true,
                tus ? ["Tus-Resumable: 1.0.0", "Upload-Defer-Length: 1", "x-signal-checksum-sha256: checksum"]
                    : ["Content-Type: application/octet-stream"],
                [], 201, "Location: /resumable\r\n",
                async () => Assert.AreEqual(new Uri(location, "/resumable"), await uploads.CreateAsync(form, "checksum", token))),
            nameof(CdnUploads.GetOffsetAsync) => new(tus ? "HEAD" : "PUT", "/signed?q=1", tus,
                tus ? ["Tus-Resumable: 1.0.0"] : ["Content-Range: bytes */14"], [],
                tus ? 200 : 308, tus ? "Upload-Offset: 5\r\n" : "Range: bytes=0-4\r\n",
                async () => Assert.AreEqual(5L, await uploads.GetOffsetAsync((uint)cdn, location, 14, headers, token))),
            nameof(CdnUploads.WriteAsync) => new(tus ? "PATCH" : "PUT", "/signed?q=1", tus,
                tus ? ["Tus-Resumable: 1.0.0", "Upload-Offset: 5", "Upload-Length: 14", "Content-Type: application/offset+octet-stream"]
                    : ["Content-Range: bytes 5-13/14", "Content-Type: application/octet-stream"],
                ciphertext, 204, tus ? "Upload-Offset: 14\r\n" : "",
                async () => Assert.AreEqual(14L, await uploads.WriteAsync((uint)cdn, location, stream, 5, 9, 14, headers, token))),
            nameof(CdnUploads.UploadAvatarAsync) => new("POST", "/", false, ["Content-Type: multipart/form-data;"], null,
                204, "", async () => Assert.AreEqual("avatar", await uploads.UploadAvatarAsync(avatar, ciphertext, cancellationToken: token))),
            _ => throw new AssertFailedException($"Missing CDN fixture for {endpoint}.")
        };

        await VerifyAsync(scenario.Status, scenario.ResponseHeaders, scenario.Invoke);
        foreach (var (status, reason) in new (int, CdnUploadFailure)[]
        {
            (400, CdnUploadFailure.InvalidRequest), (404, CdnUploadFailure.InvalidResumeLocation),
            (410, CdnUploadFailure.InvalidResumeLocation), (413, CdnUploadFailure.TooLarge),
            (415, CdnUploadFailure.ChecksumMismatch), (429, CdnUploadFailure.RateLimited)
        })
        {
            await VerifyAsync(status, "Retry-After: 12\r\n", async () =>
            {
                var error = await Assert.ThrowsExactlyAsync<CdnUploadException>(scenario.Invoke);
                Assert.AreEqual(status, error.StatusCode);
                var expected = endpoint == nameof(CdnUploads.GetOffsetAsync) ? (cdn, status) switch
                {
                    (_, 429) => CdnUploadFailure.RateLimited,
                    (2, 400) => CdnUploadFailure.InvalidRequest,
                    (2, 404 or 410) => CdnUploadFailure.InvalidResumeLocation,
                    (2, _) => CdnUploadFailure.Retryable,
                    _ => CdnUploadFailure.InvalidResumeLocation
                } : reason;
                Assert.AreEqual(expected, error.Failure);
                Assert.AreEqual(12L, error.RetryAfterSeconds);
            });
        }

        if (endpoint == nameof(CdnUploads.GetOffsetAsync))
        {
            await VerifyAsync(503, "", async () =>
            {
                var error = await Assert.ThrowsExactlyAsync<CdnUploadException>(scenario.Invoke);
                Assert.AreEqual(503, error.StatusCode);
                Assert.AreEqual(CdnUploadFailure.Retryable, error.Failure);
            });
            await VerifyAsync(scenario.Status, tus ? "Upload-Offset: 15\r\n" : "Range: bytes=0-14\r\n", async () =>
            {
                var error = await Assert.ThrowsExactlyAsync<CdnUploadException>(scenario.Invoke);
                Assert.AreEqual(scenario.Status, error.StatusCode);
                Assert.AreEqual(CdnUploadFailure.InvalidResumeLocation, error.Failure);
            });
        }

        async Task VerifyAsync(int status, string responseHeaders, Func<Task> invoke)
        {
            stream.Position = 0;
            Task server = ServiceApiTests.RunHttpAsync(fake, (head, bytes) =>
            {
                StringAssert.StartsWith(head, $"{scenario.Verb} {scenario.Path} HTTP/1.1\r\n");
                StringAssert.Contains(head, $"Host: localhost:{fake.Uri.Port}\r\n");
                if (scenario.Authorize)
                    StringAssert.Contains(head, "Authorization: Basic signed");
                else
                    Assert.DoesNotContain("authorization:", head.ToLowerInvariant());
                foreach (string header in scenario.Headers)
                    StringAssert.Contains(head.ToLowerInvariant(), header.ToLowerInvariant());
                if (scenario.Body is not null)
                    CollectionAssert.AreEqual(scenario.Body, bytes);
                else
                {
                    string multipart = Encoding.UTF8.GetString(bytes);
                    foreach (string value in new[] { "acl", "key", "policy", "Content-Type", "x-amz-algorithm",
                        "x-amz-credential", "x-amz-date", "x-amz-signature", "file" })
                        StringAssert.Contains(multipart, "name=" + value);
                    StringAssert.Contains(multipart, "encrypted");
                }

                return (status, responseHeaders, []);
            });
            await invoke();
            await server;
        }
    }

    private sealed record Scenario(string Verb, string Path, bool Authorize, string[] Headers, byte[]? Body,
        int Status, string ResponseHeaders, Func<Task> Invoke);
}
