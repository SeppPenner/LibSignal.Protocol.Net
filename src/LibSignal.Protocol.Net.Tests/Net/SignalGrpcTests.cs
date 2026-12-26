// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs and rust/net/chat/src/grpc/keys.rs request/response tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipelines;
using System.Linq;
using System.Security.Cryptography;
using System.Runtime.CompilerServices;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Grpc.KeyTransparencyService;
using LibSignal.Protocol;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using KeysRpc = LibSignal.Net.Grpc.Keys;
using MessagesRpc = LibSignal.Net.Grpc.Messages;
using ProvisioningRpc = LibSignal.Net.Grpc.Provisioning;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the HTTP/2 gRPC request mapping and trailer handling with a fake HTTP handler.</summary>
[TestClass]
public sealed class SignalGrpcTests
{
    /// <summary>Checks gRPC unary framing, method descriptor and success or failure status.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(7)]
    public async Task UnaryCall(int status)
    {
        using var handler = new FakeGrpcHandler(status);
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new System.Collections.Generic.Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var descriptor = KeyTransparencyServiceReflection.Descriptor.Services[0].FindMethodByName("DistinguishedV2");
        Task<DistinguishedResponse> Send() => client.CallAsync(descriptor, new DistinguishedRequest { Last = 42 },
            DistinguishedResponse.Parser);

        if (status == 0)
            Assert.AreEqual(43UL, (await Send()).TreeHead.TreeHead.TreeSize);
        else
            Assert.AreEqual(status, (await Assert.ThrowsExactlyAsync<SignalGrpcException>(async () => await Send())).StatusCode);
    }

    /// <summary>Reads both provisioning events and validates the gRPC status at end of stream.</summary>
    [TestMethod]
    public async Task ServerStreaming()
    {
        using var invoker = new HttpMessageInvoker(new ProvisioningHandler());
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        var events = new List<ProvisioningRpc.ProvisioningSessionEvent>();
        await foreach (var item in client.CallServerStreamingAsync(method,
            new ProvisioningRpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom(new byte[1665]) },
            ProvisioningRpc.ProvisioningSessionEvent.Parser))
            events.Add(item);
        Assert.HasCount(2, events);
        Assert.AreEqual("address", events[0].Address.ToStringUtf8());
        Assert.AreEqual("message", events[1].Message.ToStringUtf8());
    }

    /// <summary>Delivers each valid reply before a terminal protobuf or gRPC error.</summary>
    [TestMethod]
    [DataRow("success", 5)]
    [DataRow("bad item", 3)]
    [DataRow("initial permission error", 0)]
    [DataRow("trailing permission error", 5)]
    public async Task StreamResponsePermutations(string scenario, int successfulReplies)
    {
        using var handler = new StreamingReplies(scenario);
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        await using var results = client.CallServerStreamingAsync(method,
            new ProvisioningRpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom([5]) },
            ProvisioningRpc.ProvisioningSessionEvent.Parser).GetAsyncEnumerator();
        for (byte value = 0; value < successfulReplies; value++)
        {
            Assert.IsTrue(await results.MoveNextAsync());
            Assert.AreEqual(ByteString.CopyFrom([value]), results.Current.Address);
        }

        switch (scenario)
        {
            case "success":
                Assert.IsFalse(await results.MoveNextAsync());
                break;
            case "bad item":
                await Assert.ThrowsExactlyAsync<InvalidProtocolBufferException>(async () => await results.MoveNextAsync());
                break;
            default:
                var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(async () => await results.MoveNextAsync());
                Assert.AreEqual(7, error.StatusCode);
                Assert.AreEqual(ChatFailureKind.Transport, error.Kind);
                Assert.IsFalse(error.Message.Contains("potential user data", StringComparison.Ordinal));
                break;
        }
        Assert.AreEqual(1, handler.Calls);
    }

    /// <summary>Delivers each finite reply stream in order and stays complete after its terminal status.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(8)]
    [DataRow(9)]
    [DataRow(10)]
    public async Task FiniteReplyLengths(int count)
    {
        using var handler = new StreamingReplies("success", count);
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        await using var results = client.CallServerStreamingAsync(method,
            new ProvisioningRpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom([5]) },
            ProvisioningRpc.ProvisioningSessionEvent.Parser).GetAsyncEnumerator();
        for (byte value = 0; value < count; value++)
        {
            Assert.IsTrue(await results.MoveNextAsync());
            Assert.AreEqual(ByteString.CopyFrom([value]), results.Current.Address);
        }
        Assert.IsFalse(await results.MoveNextAsync());
        Assert.IsFalse(await results.MoveNextAsync());
        Assert.AreEqual(1, handler.Calls);
    }

    /// <summary>Keeps an empty open reply stream pending until the server closes it.</summary>
    [TestMethod]
    public async Task PendingReplyStreamDoesNotFinishEarly()
    {
        var clock = new FakeTimeProvider();
        var body = new Pipe();
        using Stream stream = body.Reader.AsStream();
        using var handler = new StreamingReplies("success", replyCount: 0, responseBody: stream);
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions { TimeProvider = clock, StreamingRequestTimeout = TimeSpan.FromSeconds(30) },
            ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        await using var results = client.CallServerStreamingAsync(method,
            new ProvisioningRpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom([5]) },
            ProvisioningRpc.ProvisioningSessionEvent.Parser).GetAsyncEnumerator();
        Task<bool> next = results.MoveNextAsync().AsTask();
        try
        {
            clock.Advance(TimeSpan.FromSeconds(10));
            Assert.IsFalse(next.IsCompleted);
        }
        finally
        {
            await body.Writer.CompleteAsync();
        }
        Assert.IsFalse(await next.WaitAsync(TimeSpan.FromSeconds(15)));
        Assert.AreEqual(1, handler.Calls);
    }

    /// <summary>Stops reading after a malformed reply and preserves every earlier valid item.</summary>
    [TestMethod]
    [DataRow(0, true)]
    [DataRow(1, true)]
    [DataRow(2, true)]
    [DataRow(3, true)]
    [DataRow(3, false)]
    public async Task StopsAtFirstInvalidFrame(int successfulReplies, bool hasFollowingFrame)
    {
        using var handler = new StreamingReplies("bad item", replyCount: successfulReplies + (hasFollowingFrame ? 2 : 1),
            badItemIndex: successfulReplies);
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        await using var results = client.CallServerStreamingAsync(method,
            new ProvisioningRpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom([5]) },
            ProvisioningRpc.ProvisioningSessionEvent.Parser).GetAsyncEnumerator();
        for (byte value = 0; value < successfulReplies; value++)
        {
            Assert.IsTrue(await results.MoveNextAsync());
            Assert.AreEqual(ByteString.CopyFrom([value]), results.Current.Address);
        }
        await Assert.ThrowsExactlyAsync<InvalidProtocolBufferException>(async () => await results.MoveNextAsync());
        Assert.IsFalse(await results.MoveNextAsync());
        Assert.AreEqual(handler.EndOfInvalidFrame, handler.ResponseStream!.BytesRead);
        Assert.AreEqual(1, handler.Calls);
    }

    /// <summary>Rejects mismatched request descriptors before invoking the transport.</summary>
    [TestMethod]
    public void StreamInvalidRequest()
    {
        using var handler = new StreamingReplies("success");
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        var error = Assert.ThrowsExactly<ArgumentException>(() => client.CallServerStreamingAsync(method, new Empty(),
            ProvisioningRpc.ProvisioningSessionEvent.Parser));
        Assert.AreEqual("method", error.ParamName);
        Assert.AreEqual(0, handler.Calls);
    }

    /// <summary>Propagates a failed HTTP transport before any response frame can be read.</summary>
    [TestMethod]
    public async Task StreamHttpTransportFailure()
    {
        using var handler = new StreamingReplies("transport failure");
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        await using var results = client.CallServerStreamingAsync(method,
            new ProvisioningRpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom([5]) },
            ProvisioningRpc.ProvisioningSessionEvent.Parser).GetAsyncEnumerator();
        var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(async () => await results.MoveNextAsync());
        Assert.AreEqual(HttpRequestError.HttpProtocolError, error.HttpRequestError);
        Assert.AreEqual(1, handler.Calls);
    }

    /// <summary>Loads the supplemental service descriptors using their upstream HTTP/2 names.</summary>
    [TestMethod]
    public void SupplementalServiceDescriptors()
    {
        (FileDescriptor File, string Service, string Method)[] services =
        [
            (LibSignal.Net.Grpc.CallQuality.CallQualityReflection.Descriptor, "org.signal.chat.calling.quality.CallQuality",
                "SubmitCallQualitySurvey"),
            (LibSignal.Net.Grpc.Calling.CallingReflection.Descriptor, "org.signal.chat.calling.Calling", "GetCallingRelays"),
            (LibSignal.Net.Grpc.Credentials.CredentialsReflection.Descriptor, "org.signal.chat.credentials.Credentials",
                "GetDeliveryCertificate"),
            (LibSignal.Net.Grpc.Donations.DonationsReflection.Descriptor, "org.signal.chat.donations.Donations", "CreateDonationPermits"),
            (LibSignal.Net.Grpc.Purchase.LoginPurchaseReflection.Descriptor, "org.signal.chat.purchase.LoginPurchase", "CreateLoginReceiptCredential"),
            (LibSignal.Net.Grpc.Purchase.OneTimeDonationsReflection.Descriptor, "org.signal.chat.purchase.OneTimeDonations", "CreateBoostReceiptCredential"),
            (LibSignal.Net.Grpc.Payments.PaymentsReflection.Descriptor, "org.signal.chat.payments.Payments", "GetCurrencyConversions"),
            (LibSignal.Net.Grpc.Purchase.ProductConfigurationReflection.Descriptor, "org.signal.chat.purchase.ProductConfiguration",
                "GetConfiguration"),
            (LibSignal.Net.Grpc.RemoteConfiguration.RemoteConfigurationReflection.Descriptor,
                "org.signal.chat.remoteconfiguration.RemoteConfiguration", "GetConfiguration"),
            (LibSignal.Net.Grpc.Purchase.SubscriptionsReflection.Descriptor, "org.signal.chat.purchase.Subscriptions",
                "GetSubscriptionInformation"),
        ];
        foreach (var (file, service, method) in services)
        {
            var descriptor = System.Linq.Enumerable.Single(file.Services, entry => entry.FullName == service);
            Assert.IsNotNull(descriptor.FindMethodByName(method), method);
        }
        Assert.AreEqual("org.signal.chat.profile", LibSignal.Net.Grpc.Profile.PlaintextProfileDataReflection.Descriptor.Package);
    }

    /// <summary>Uses the upstream versioned remote configuration keys and the exact WebSocket override value.</summary>
    [TestMethod]
    public void RemoteWebSocketOverride()
    {
        var config = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["grpc.AccountsAnonymousLookupUsernameHash"] = "ws",
            ["grpc.AccountsAnonymousLookupUsernameLink"] = "ws",
            ["grpc.MessagesSendMessage"] = "grpc",
            ["grpc.AttachmentsGetUploadForm"] = "WS",
        };
        Assert.IsTrue(ChatConnection.UseWebSocket(config, "grpc.AccountsAnonymousLookupUsernameHash"));
        Assert.IsFalse(ChatConnection.UseWebSocket(config, "grpc.AccountsAnonymousLookupUsernameLink.2"));
        Assert.IsFalse(ChatConnection.UseWebSocket(config, "grpc.MessagesSendMessage"));
        Assert.IsFalse(ChatConnection.UseWebSocket(config, "grpc.AttachmentsGetUploadForm"));
    }

    /// <summary>Pairs identity key results in order and rejects missing, extra or malformed responses.</summary>
    [TestMethod]
    [DataRow("valid")]
    [DataRow("extra")]
    [DataRow("short")]
    [DataRow("empty")]
    [DataRow("malformed-key")]
    [DataRow("no requests")]
    public async Task IdentityKeyResults(string scenario)
    {
        var newKey = IdentityFixtureKey((byte)'p');
        var aci = new Aci(new Guid("9d0652a3-dcc3-4d11-975f-74d61598733f")).ToServiceId();
        var pni = new Pni(new Guid("796abedb-ca4e-4f18-8803-1fde5b921f9f")).ToServiceId();
        var another = new Aci(new Guid("38381c3b-2606-4ca7-9310-7cb927f2ab4a")).ToServiceId();
        (ServiceId Account, IdentityKey Key)[] accounts = [(aci, IdentityFixtureKey(1)), (pni, IdentityFixtureKey(2)), (another, IdentityFixtureKey(3))];
        string[] fingerprints = ["06b34ba4", "18e55486", "00078fd2"];
        var replies = new List<KeysRpc.CheckIdentityKeyResponse>
        {
            new() { TargetNotFound = new() },
            new() { IdentityKey = ByteString.CopyFrom(newKey.Serialize()) },
            new() { Matched = new Empty() },
        };
        switch (scenario)
        {
            case "extra":
                replies.Add(replies[2]);
                break;
            case "short":
                replies.RemoveAt(2);
                break;
            case "empty":
                replies[1].ClearResponse();
                break;
            case "malformed-key":
                replies[1].IdentityKey = ByteString.CopyFromUtf8("oops");
                break;
            case "no requests":
                accounts = [];
                fingerprints = [];
                replies.Clear();
                break;
        }

        using var transport = new HttpMessageInvoker(new IdentityCheckHandler(accounts, replies, fingerprints));
        using var client = new SignalGrpcClient(new Uri("https://localhost"), transport,
            new Dictionary<string, string> { ["authorization"] = "Basic dGVzdDp0ZXN0" }, new SignalNetworkOptions(), ownsTransport: false);
        var result = new List<IdentityKeyCheckResult>();
        var (expectedCount, failure) = scenario switch
        {
            "valid" => (3, (string?)null),
            "extra" => (3, "Received more identity key responses than requests."),
            "short" => (2, "Received fewer identity key responses than requests."),
            "empty" => (1, "Missing identity key check result."),
            "malformed-key" => (1, "Invalid identity key in the check response."),
            _ => (0, null),
        };
        if (failure is null)
            await ReadAsync();
        else
            Assert.AreEqual(failure, (await Assert.ThrowsExactlyAsync<InvalidDataException>(ReadAsync)).Message);
        IdentityKeyCheckResult[] expected =
        [
            new(aci, IdentityKeyCheckOutcome.AccountNotFound),
            new(pni, IdentityKeyCheckOutcome.NewKey, newKey),
            new(another, IdentityKeyCheckOutcome.Matched),
        ];
        CollectionAssert.AreEqual(expected[..expectedCount], result);

        async Task ReadAsync()
        {
            await foreach (var item in client.CheckIdentityKeysAsync(accounts))
                result.Add(item);
        }
    }

    /// <summary>Pairs each verified response with its account and preserves the first terminal stream error.</summary>
    [TestMethod]
    [DataRow(0, 0, "success", 0)]
    [DataRow(3, 3, "success", 3)]
    [DataRow(2, 4, "extra", 2)]
    [DataRow(5, 3, "missing", 3)]
    [DataRow(3, 3, "malformed", 1)]
    [DataRow(1, 1, "service", 1)]
    [DataRow(2, 1, "service", 1)]
    [DataRow(3, 1, "service", 1)]
    public async Task OriginalIdentityKeyStreamPairing(int accountCount, int replyCount, string scenario, int accepted)
    {
        var key = IdentityFixtureKey(1);
        var accounts = Enumerable.Range(1, accountCount).Select(i =>
            (new Aci(new Guid(i, 0, 0, new byte[8])).ToServiceId(), key)).ToArray();
        var replies = Enumerable.Range(0, replyCount).Select(i => scenario == "malformed" && i == 1
            ? new KeysRpc.CheckIdentityKeyResponse() : new KeysRpc.CheckIdentityKeyResponse { Matched = new Empty() }).ToList();
        using var transport = new HttpMessageInvoker(new IdentityCheckHandler(accounts, replies,
            statusDetails: scenario == "service" ? IdentityServiceErrorDetails() : null));
        using var client = new SignalGrpcClient(new Uri("https://localhost"), transport,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        await using var results = client.CheckIdentityKeysAsync(accounts).GetAsyncEnumerator();
        for (int i = 0; i < accepted; i++)
        {
            Assert.IsTrue(await results.MoveNextAsync());
            Assert.AreEqual(new IdentityKeyCheckResult(accounts[i].Item1, IdentityKeyCheckOutcome.Matched), results.Current);
        }
        if (scenario == "success")
            Assert.IsFalse(await results.MoveNextAsync());
        else if (scenario == "service")
        {
            var failure = await Assert.ThrowsExactlyAsync<SignalGrpcException>(() => results.MoveNextAsync().AsTask());
            Assert.AreEqual(ChatFailureKind.ServerSideError, failure.Kind);
        }
        else
        {
            string expected = scenario switch
            {
                "extra" => "Received more identity key responses than requests.",
                "missing" => "Received fewer identity key responses than requests.",
                _ => "Missing identity key check result.",
            };
            Assert.AreEqual(expected, (await Assert.ThrowsExactlyAsync<InvalidDataException>(() => results.MoveNextAsync().AsTask())).Message);
        }
    }

    private static IdentityKey IdentityFixtureKey(byte fill) =>
        IdentityKey.Deserialize([0x05, .. Enumerable.Repeat(fill, 32)]);

    private static string IdentityServiceErrorDetails()
    {
        using var metadata = new MemoryStream();
        using (var fields = new CodedOutputStream(metadata, leaveOpen: true))
        {
            fields.WriteTag(1, WireFormat.WireType.LengthDelimited);
            fields.WriteString("UNAVAILABLE");
            fields.WriteTag(2, WireFormat.WireType.LengthDelimited);
            fields.WriteString("grpc.chat.signal.org");
        }
        var detail = new Any { TypeUrl = "type.googleapis.com/google.rpc.ErrorInfo", Value = ByteString.CopyFrom(metadata.ToArray()) };
        using var status = new MemoryStream();
        using (var fields = new CodedOutputStream(status, leaveOpen: true))
        {
            fields.WriteTag(1, WireFormat.WireType.Varint);
            fields.WriteInt32(14);
            fields.WriteTag(3, WireFormat.WireType.LengthDelimited);
            fields.WriteMessage(detail);
        }
        return Convert.ToBase64String(status.ToArray());
    }

    private sealed class IdentityCheckHandler((ServiceId Account, IdentityKey Key)[] accounts,
        List<KeysRpc.CheckIdentityKeyResponse> replies, string[]? fingerprints = null, string? statusDetails = null) : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Assert.AreEqual("/org.signal.chat.keys.KeysAnonymous/CheckIdentityKeys", request.RequestUri!.AbsolutePath);
            Assert.IsNull(request.Headers.Authorization);
            byte[] requests = await request.Content!.ReadAsByteArrayAsync(token);
            int offset = 0;
            int index = 0;
            foreach (var (account, key) in accounts)
            {
                Assert.AreEqual(0, requests[offset]);
                int length = BinaryPrimitives.ReadInt32BigEndian(requests.AsSpan(offset + 1));
                var fingerprint = KeysRpc.CheckIdentityKeyRequest.Parser.ParseFrom(requests.AsSpan(offset + 5, length));
                Assert.AreEqual(ChatConnection.ToGrpcServiceId(account), fingerprint.TargetIdentifier);
                byte[] expected = fingerprints is null ? SHA256.HashData(key.Serialize())[..4] : Convert.FromHexString(fingerprints[index]);
                CollectionAssert.AreEqual(expected, fingerprint.Fingerprint.ToByteArray());
                offset += length + 5;
                index++;
            }
            Assert.AreEqual(requests.Length, offset);

            using var body = new MemoryStream();
            byte[] header = new byte[5];
            foreach (var reply in replies)
            {
                byte[] bytes = reply.ToByteArray();
                BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(1), bytes.Length);
                body.Write(header);
                body.Write(bytes);
            }
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body.ToArray()) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            response.TrailingHeaders.Add("grpc-status", statusDetails is null ? "0" : "14");
            if (statusDetails is not null)
                response.TrailingHeaders.Add("grpc-status-details-bin", statusDetails);
            return response;
        }
    }

    /// <summary>Exchanges frames before the client closes its send stream and observes the final status.</summary>
    [TestMethod]
    [DataRow(false, 0, false)]
    [DataRow(true, 7, false)]
    [DataRow(false, 0, true)]
    public async Task BidirectionalStreaming(bool keys, int status, bool fronted)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var tls = new LocalSignalWebSocket();
        using var rejected = new LocalSignalWebSocket();
        var builder = WebApplication.CreateSlimBuilder([]);
        builder.WebHost.ConfigureKestrel(server =>
            server.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = HttpProtocols.Http2;
                listen.UseHttps(tls.Certificate);
            }));
        await using var app = builder.Build();
        string path = keys ? "/org.signal.chat.keys.KeysAnonymous/CheckIdentityKeys"
            : "/org.signal.chat.messages.Messages/GetMessages";
        app.MapPost(fronted ? "/service" + path : path, async context =>
        {
            if (fronted)
                Assert.AreEqual("front.example", context.Request.Host.Value);
            context.Response.ContentType = "application/grpc";
            context.Response.DeclareTrailer("grpc-status");
            byte[] frame = new byte[5];
            for (int i = 0; i < 2; i++)
            {
                await context.Request.Body.ReadExactlyAsync(frame, stop.Token);
                CollectionAssert.AreEqual(new byte[5], frame);
                await context.Response.Body.WriteAsync(frame, stop.Token);
                await context.Response.Body.FlushAsync(stop.Token);
            }
            Assert.AreEqual(0, await context.Request.Body.ReadAsync(frame, stop.Token));
            context.Response.AppendTrailer("grpc-status", status.ToString(System.Globalization.CultureInfo.InvariantCulture));
        });
        await app.StartAsync(stop.Token);
        var address = new UriBuilder(System.Linq.Enumerable.Single(app.Urls)) { Host = fronted ? "service.invalid" : "localhost" }.Uri;
        var clock = new FakeTimeProvider();
        var options = new SignalNetworkOptions { Tls = tls.Trust, TimeProvider = clock, UseIpv6 = false, UseDnsOverHttps = false };
        var bad = new SignalCensorshipRoutes.Front("localhost", "bad.example", "/bad", rejected.Trust, rejected.Uri.Port, Http2: true);
        var front = new SignalCensorshipRoutes.Front("localhost", "front.example", "/service", tls.Trust, address.Port, Http2: true);
        Task failedRoute = fronted ? rejected.RunTlsAsync((_, _) => Task.CompletedTask) : Task.CompletedTask;
        using var invoker = new HttpMessageInvoker(new SignalSockets(options, [IPAddress.Loopback], address.IdnHost)
            .CreateHttpServiceHandler(address, configuredRoutes: fronted ? [new(bad), new(front)] : null));
        using var client = new SignalGrpcClient(address, invoker, new Dictionary<string, string>(), options, ownsTransport: false);
        if (keys)
            await Exchange(KeysRpc.KeysReflection.Descriptor.FindTypeByName<Google.Protobuf.Reflection.ServiceDescriptor>("KeysAnonymous")
                .FindMethodByName("CheckIdentityKeys"), KeysRpc.CheckIdentityKeyRequest.Parser, KeysRpc.CheckIdentityKeyResponse.Parser);
        else
            await Exchange(MessagesRpc.MessagesReflection.Descriptor.FindTypeByName<Google.Protobuf.Reflection.ServiceDescriptor>("Messages")
                .FindMethodByName("GetMessages"), MessagesRpc.GetMessagesRequest.Parser, MessagesRpc.GetMessagesResponse.Parser);
        await failedRoute.WaitAsync(stop.Token);
        if (fronted)
            Assert.IsTrue(options.Routes.Delay(new RouteHistory.RouteKey("localhost", rejected.Uri.Port, "127.0.0.1"), TimeSpan.Zero) > TimeSpan.Zero);

        async Task Exchange<TRequest, TResponse>(Google.Protobuf.Reflection.MethodDescriptor method,
            MessageParser<TRequest> requestParser, MessageParser<TResponse> responseParser)
            where TRequest : IMessage<TRequest> where TResponse : IMessage<TResponse>
        {
            var firstReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var replies = client.CallBidirectionalStreamingAsync(method, Requests(), requestParser, responseParser)
                .GetAsyncEnumerator(stop.Token);
            Assert.IsTrue(await replies.MoveNextAsync());
            firstReceived.SetResult();
            Assert.IsTrue(await replies.MoveNextAsync());
            if (status == 0)
                Assert.IsFalse(await replies.MoveNextAsync());
            else
                Assert.AreEqual(status, (await Assert.ThrowsExactlyAsync<SignalGrpcException>(async () =>
                    await replies.MoveNextAsync())).StatusCode);

            async IAsyncEnumerable<TRequest> Requests([EnumeratorCancellation] CancellationToken token = default)
            {
                yield return requestParser.ParseFrom(Array.Empty<byte>());
                await firstReceived.Task.WaitAsync(token);
                yield return requestParser.ParseFrom(Array.Empty<byte>());
            }
        }
    }

    private sealed class StreamingReplies(string scenario, int replyCount = 5, int badItemIndex = 3, Stream? responseBody = null)
        : HttpMessageHandler
    {
        internal int Calls { get; private set; }
        internal long EndOfInvalidFrame { get; private set; }
        internal ObservedReplyStream? ResponseStream { get; private set; }

        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            byte[] frame = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            Assert.AreEqual(ByteString.CopyFrom([5]), ProvisioningRpc.OpenProvisioningSessionRequest.Parser.ParseFrom(frame.AsSpan(5)).PublicKey);
            if (scenario == "transport failure")
                throw new HttpRequestException(HttpRequestError.HttpProtocolError, "Local HTTP/2 transport error.");

            using var body = new MemoryStream();
            for (byte value = 0; value < replyCount; value++)
            {
                bool malformed = scenario == "bad item" && value == badItemIndex;
                byte[] payload = malformed ? [0x80] :
                    new ProvisioningRpc.ProvisioningSessionEvent { Address = ByteString.CopyFrom([value]) }.ToByteArray();
                var header = new byte[5];
                BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(1), payload.Length);
                body.Write(header);
                body.Write(payload);
                if (malformed)
                    EndOfInvalidFrame = body.Position;
            }
            if (responseBody is null)
                ResponseStream = new ObservedReplyStream(body.ToArray());
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(responseBody ?? ResponseStream!) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            var headers = scenario == "initial permission error" ? response.Headers : response.TrailingHeaders;
            headers.Add("grpc-status", scenario.EndsWith("permission error", StringComparison.Ordinal) ? "7" : "0");
            headers.Add("grpc-message", "potential user data");
            return response;
        }
    }

    private sealed class ObservedReplyStream(byte[] content) : MemoryStream(content)
    {
        internal long BytesRead { get; private set; }

        /// <inheritdoc/>
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int count = await base.ReadAsync(buffer, cancellationToken);
            BytesRead += count;
            return count;
        }
    }

    private sealed class ProvisioningHandler : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.AreEqual("/org.signal.chat.provisioning.ProvisioningAnonymous/OpenProvisioningSession",
                request.RequestUri!.AbsolutePath);
            byte[] first = new ProvisioningRpc.ProvisioningSessionEvent { Address = ByteString.CopyFromUtf8("address") }.ToByteArray();
            byte[] second = new ProvisioningRpc.ProvisioningSessionEvent { Message = ByteString.CopyFromUtf8("message") }.ToByteArray();
            byte[] body = new byte[10 + first.Length + second.Length];
            BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(1), first.Length);
            first.CopyTo(body, 5);
            BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(6 + first.Length), second.Length);
            second.CopyTo(body, 10 + first.Length);
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            response.TrailingHeaders.Add("grpc-status", "0");
            return Task.FromResult(response);
        }
    }

    private sealed class FakeGrpcHandler(int status) : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.AreEqual(HttpMethod.Post, request.Method);
            Assert.AreEqual(HttpVersion.Version20, request.Version);
            Assert.AreEqual("/kt_query.KeyTransparencyQueryService/DistinguishedV2", request.RequestUri!.AbsolutePath);
            Assert.AreEqual("application/grpc", request.Content!.Headers.ContentType!.MediaType);
            byte[] frame = await request.Content.ReadAsByteArrayAsync(cancellationToken);
            Assert.AreEqual(0, frame[0]);
            Assert.AreEqual(frame.Length - 5, BinaryPrimitives.ReadInt32BigEndian(frame.AsSpan(1)));
            Assert.AreEqual(42UL, DistinguishedRequest.Parser.ParseFrom(frame.AsSpan(5)).Last);

            byte[] payload = new DistinguishedResponse { TreeHead = new FullTreeHead { TreeHead = new TreeHead { TreeSize = 43 } } }
                .ToByteArray();
            byte[] body = status == 0 ? new byte[5 + payload.Length] : [];
            if (status == 0)
            {
                BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(1), payload.Length);
                payload.CopyTo(body, 5);
            }
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            response.TrailingHeaders.Add("grpc-status", status.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return response;
        }
    }
}
