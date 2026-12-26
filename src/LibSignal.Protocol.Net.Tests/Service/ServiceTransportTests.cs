// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/NetworkResultTest.kt,
// api/websocket/SignalWebSocketTest.kt, internal/websocket/LibSignalChatConnectionTest.kt,
// api/util/CredentialsProviderTest.kt, internal/push/GroupMismatchedDevicesTest.kt, GroupStaleDevicesTest.kt,
// ContentRange_parse_Test.kt and ContentRange_parse_withInvalidStrings_Test.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.WebSocket;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Microsoft.Extensions.Time.Testing;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the service chat adapter and Android-compatible response mappings.</summary>
[TestClass]
public sealed class ServiceTransportTests
{
    /// <summary>Reads revision ranges in the same header format as Android.</summary>
    [TestMethod]
    [DataRow("versions 1-2/3", 1, 2, 3)]
    [DataRow("versions 23-45/67", 23, 45, 67)]
    public void ParseVersionRange(string header, int start, int end, int total) =>
        Assert.AreEqual(new ContentRange(start, end, total), ContentRange.Parse(header));

    /// <summary>Rejects malformed version range headers.</summary>
    [TestMethod]
    [DataRow(null)]
    [DataRow("")]
    [DataRow("23-45/67")]
    [DataRow("ersions 23-45/67")]
    [DataRow("versions 23-45")]
    [DataRow("versions a-b/c")]
    [DataRow("versions 0-9000000000/67")]
    [DataRow("versions 23-45/67\n")]
    public void InvalidVersionRange(string? header) => Assert.IsNull(ContentRange.Parse(header));

    /// <summary>Distinguishes primary, secondary, and pre-registration credentials.</summary>
    [TestMethod]
    [DataRow(1, "12345678-1234-1234-1234-123456789012")]
    [DataRow(42, "12345678-1234-1234-1234-123456789012.42")]
    public void DeviceCredentials(int device, string expected)
    {
        var credentials = new CredentialsProvider(new Aci(Guid.Parse("12345678-1234-1234-1234-123456789012")),
            null, null, new DeviceId(device), "secret");
        Assert.AreEqual(expected, credentials.Username);
        Assert.AreEqual(expected, credentials.GetCredentials()?.Username);
        Assert.DoesNotContain("secret", credentials.ToString());
    }

    /// <summary>Uses the phone number for registration requests before assigning an ACI.</summary>
    [TestMethod]
    public void RegistrationCredentials()
    {
        var credentials = new CredentialsProvider(null, null, E164.Parse("+12025550123"), new DeviceId(1), "secret");
        Assert.IsTrue(credentials.IsInvalid);
        Assert.IsNull(credentials.Username);
        Assert.IsNull(credentials.GetCredentials());
        Assert.AreEqual("+12025550123", credentials.GetRestCredentials()?.Username);
    }

    /// <summary>Decodes the upstream arrays of group device errors.</summary>
    [TestMethod]
    public void GroupDeviceErrors()
    {
        var mismatch = ServiceResponseMapper.ReadJson<GroupMismatchedDevices[]>("""
            [
              {"uuid":"12345678-1234-1234-1234-123456789012","devices":{"missingDevices":[1,2],"extraDevices":[3]}},
              {"uuid":"22345678-1234-1234-1234-123456789012","devices":{"missingDevices":[],"extraDevices":[2]}}
            ]
            """u8.ToArray());
        var stale = ServiceResponseMapper.ReadJson<GroupStaleDevices[]>("""
            [
              {"uuid":"12345678-1234-1234-1234-123456789012","devices":{"staleDevices":[3]}},
              {"uuid":"22345678-1234-1234-1234-123456789012","devices":{"staleDevices":[2]}}
            ]
            """u8.ToArray());
        Assert.HasCount(2, mismatch);
        Assert.HasCount(2, stale);
        Assert.AreEqual("12345678-1234-1234-1234-123456789012", mismatch[0].Uuid);
        Assert.AreEqual("22345678-1234-1234-1234-123456789012", mismatch[1].Uuid);
        Assert.AreEqual("12345678-1234-1234-1234-123456789012", stale[0].Uuid);
        Assert.AreEqual("22345678-1234-1234-1234-123456789012", stale[1].Uuid);
        CollectionAssert.AreEqual(new[] { 1, 2 }, mismatch[0].Devices.MissingDevices!.ToArray());
        CollectionAssert.AreEqual(new[] { 3 }, mismatch[0].Devices.ExtraDevices!.ToArray());
        CollectionAssert.AreEqual(new[] { 2 }, mismatch[1].Devices.ExtraDevices!.ToArray());
        Assert.IsEmpty(mismatch[1].Devices.MissingDevices!);
        CollectionAssert.AreEqual(new[] { 3 }, stale[0].Devices.StaleDevices!.ToArray());
        CollectionAssert.AreEqual(new[] { 2 }, stale[1].Devices.StaleDevices!.ToArray());
    }

    /// <summary>Captures success, transport, status, and malformed application responses.</summary>
    [TestMethod]
    public async Task NetworkResults()
    {
        var success = await NetworkResult<int>.CaptureAsync(_ => Task.FromResult(123));
        Assert.AreEqual(123, success.GetValueOrThrow());

        var status = new ServiceStatusException(new ChatResponse(429, "Too Many Requests", ["Retry-After: 30"], "{}"u8.ToArray()));
        var limited = (NetworkResult<int>.StatusCodeError)await NetworkResult<int>.CaptureAsync(_ => Task.FromException<int>(status));
        Assert.AreEqual(429, limited.Error.StatusCode);
        Assert.AreEqual(30L, limited.Error.RetryAfterSeconds);
        Assert.AreSame(status, Assert.ThrowsExactly<ServiceStatusException>(() => limited.GetValueOrThrow()));

        var networkError = new IOException("closed");
        var network = (NetworkResult<int>.NetworkError)await NetworkResult<int>.CaptureAsync(_ => Task.FromException<int>(networkError));
        Assert.AreSame(networkError, network.Error);
        var invalid = await NetworkResult<int>.CaptureAsync(_ => Task.FromResult(ServiceResponseMapper.ReadJson<int>("{"u8.ToArray())));
        Assert.IsInstanceOfType<NetworkResult<int>.ApplicationError>(invalid);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsExactlyAsync<TaskCanceledException>(() =>
            NetworkResult<int>.CaptureAsync(Task.FromCanceled<int>, cancellation.Token));
    }

    /// <summary>Transforms and chains successes while preserving the original failure without invoking callbacks.</summary>
    [TestMethod]
    public async Task ComposeResults()
    {
        NetworkResult<int> success = new NetworkResult<int>.Success(20);
        Assert.AreEqual(21, success.Map(value => value + 1).GetValueOrThrow());
        var chained = await success.ThenAsync((value, _) => NetworkResult<int>.CaptureAsync(_ => Task.FromResult(value * 2)));
        Assert.AreEqual(40, chained.GetValueOrThrow());

        var error = new IOException("closed");
        NetworkResult<int> failed = new NetworkResult<int>.NetworkError(error);
        var mapped = failed.Map<string>(_ => throw new AssertFailedException("Mapping should not run."));
        Assert.AreSame(error, ((NetworkResult<string>.NetworkError)mapped).Error);
        var skipped = await failed.ThenAsync<string>((_, _) => throw new AssertFailedException("Chaining should not run."));
        Assert.AreSame(error, ((NetworkResult<string>.NetworkError)skipped).Error);
    }

    /// <summary>Checks existing-connection reads, upgrade auth, health events, delivery and acknowledgement.</summary>
    [TestMethod]
    public async Task ChatHealthAndDelivery()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.Contains(request, "Basic ZGV2aWNlOnNlY3JldA==");
            using WebSocket peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request,
                "x-signal-timestamp: 123\r\nx-signal-alert: one,two\r\n", token);
            var keepAlive = await ReadRequestAsync(peer, token);
            Assert.AreEqual("/v1/keepalive", keepAlive.Path);
            await ReplyAsync(peer, keepAlive, 200, null, token);
            var rejected = await ReadRequestAsync(peer, token);
            await ReplyAsync(peer, rejected, 429, """{"error":"slow down"}""", token, "Retry-After: 12");
            await PushAsync(peer, "/api/v1/message", 27, ByteString.CopyFromUtf8("envelope"), token);
            var ack = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token));
            Assert.AreEqual(27UL, ack.Response.Id);
            Assert.AreEqual(200U, ack.Response.Status);
        });

        var monitor = new Monitor();
        await using var socket = OpenChat(fake, true, monitor);
        Assert.AreEqual(WebSocketConnectionState.Disconnected, socket.State);
        Assert.ThrowsExactly<IOException>(() => socket.ReadDeliveriesAsync(fake.Token));
        await socket.ConnectAsync(fake.Token);
        Assert.AreEqual(WebSocketConnectionState.Connected, socket.State);
        await socket.SendKeepAliveAsync(fake.Token);
        var failed = await Assert.ThrowsExactlyAsync<ServiceStatusException>(
            () => socket.SendJsonAsync(HttpMethod.Get, "/rejected", cancellationToken: fake.Token));
        Assert.AreEqual(429, failed.StatusCode);
        Assert.AreEqual(12L, failed.RetryAfterSeconds);
        await using var deliveries = socket.ReadDeliveriesAsync(fake.Token).GetAsyncEnumerator();
        Assert.IsTrue(await deliveries.MoveNextAsync());
        var incoming = (ChatIncomingMessage)deliveries.Current;
        Assert.AreEqual("envelope", System.Text.Encoding.UTF8.GetString(incoming.Envelope.Span));
        await incoming.AcknowledgeAsync(200, fake.Token);
        Assert.AreEqual((123UL, true), await monitor.Timestamp.Task.WaitAsync(fake.Token));
        CollectionAssert.AreEqual(new[] { "one", "two" }, await monitor.Alerts.Task.WaitAsync(fake.Token));
        Assert.IsTrue(monitor.KeepAlive);
        Assert.AreEqual(429, monitor.Error);
        await server;
    }

    /// <summary>Maps authenticated upgrade rejection and app expiry to distinct states.</summary>
    [TestMethod]
    [DataRow(403, (int)WebSocketConnectionState.AuthenticationFailed)]
    [DataRow(499, (int)WebSocketConnectionState.RemoteDeprecated)]
    public async Task UpgradeFailure(int status, int expected)
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, _, token) =>
            await ssl.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
                $"HTTP/1.1 {status} Rejected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), token));
        await using var socket = OpenChat(fake, true);
        var failure = await Assert.ThrowsExactlyAsync<ServiceStatusException>(() => socket.ConnectAsync(fake.Token));
        Assert.AreEqual(status, failure.StatusCode);
        Assert.AreEqual((WebSocketConnectionState)expected, socket.State);
        await server;
    }

    /// <summary>Cancels a pending connection when the caller disconnects.</summary>
    [TestMethod]
    public async Task DisconnectWhileConnecting()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var socket = new SignalWebSocket(async token =>
        {
            started.SetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            throw new AssertFailedException("Expected cancellation during the handshake.");
        }, false);
        Task connect = socket.ConnectAsync(TestContext.CancellationTokenSource.Token);
        await started.Task;
        Assert.AreEqual(WebSocketConnectionState.Connecting, socket.State);
        await socket.DisconnectAsync(TestContext.CancellationTokenSource.Token);
        await Assert.ThrowsExactlyAsync<TaskCanceledException>(() => connect);
        Assert.AreEqual(WebSocketConnectionState.Disconnected, socket.State);
    }

    /// <summary>Registers a lease without opening the connection, then closes the idle socket after the lease is released.</summary>
    [TestMethod]
    public async Task IdleLease()
    {
        using var fake = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider();
        int connections = 0;
        await using var socket = new SignalWebSocket(async token =>
        {
            Interlocked.Increment(ref connections);
            return await ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(), NetworkOptions(fake), token);
        }, false, timeProvider: clock, idleTimeout: TimeSpan.FromSeconds(5));
        await socket.RegisterKeepAliveTokenAsync("lease", connect: false, cancellationToken: fake.Token);
        Assert.AreEqual(0, connections);
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            try
            {
                var result = await peer.ReceiveAsync(new byte[64].AsMemory(), token);
                Assert.AreEqual(WebSocketMessageType.Close, result.MessageType);
            }
            catch (WebSocketException) when (!token.IsCancellationRequested)
            {
                // Disposing the chat transport also closes the underlying TLS stream.
            }
        });
        await socket.ConnectAsync(fake.Token);
        Assert.IsTrue(socket.IsConnectedDirectly);
        clock.Advance(TimeSpan.FromMinutes(1));
        Assert.AreEqual(WebSocketConnectionState.Connected, socket.State);
        await socket.RemoveKeepAliveTokenAsync("lease", fake.Token);
        clock.Advance(TimeSpan.FromSeconds(5));
        await server;
        while (socket.State == WebSocketConnectionState.Disconnecting)
            await Task.Delay(TimeSpan.FromMilliseconds(10), fake.Token);
        Assert.AreEqual(WebSocketConnectionState.Disconnected, socket.State);
    }

    /// <summary>Keeps batches and acknowledgements tied to the socket that delivered the messages.</summary>
    [TestMethod]
    public async Task MessageBatches()
    {
        using var fake = new LocalSignalWebSocket();
        int connections = 0;
        await using var socket = new SignalWebSocket(token =>
        {
            Interlocked.Increment(ref connections);
            return ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions { Credentials = new SignalCredentials("device", "secret") },
                NetworkOptions(fake), token);
        }, true);
        Assert.ThrowsExactly<IOException>(() => socket.ReadMessageBatchAsync(1, TimeSpan.FromSeconds(5),
            (_, _) => Task.CompletedTask, fake.Token));
        Assert.AreEqual(0, connections);
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await PushAsync(peer, "/api/v1/message", 7, new LibSignal.Service.Proto.Envelope { ClientTimestamp = 7 }.ToByteString(), token);
            await PushAsync(peer, "/api/v1/message", 8, ByteString.CopyFrom(new byte[] { 255 }), token);
            await PushAsync(peer, "/api/v1/queue/empty", 100, ByteString.Empty, token);
            for (ulong id = 7; id < 9; id++)
            {
                var ack = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, token));
                Assert.AreEqual(id, ack.Response.Id);
                Assert.AreEqual(200U, ack.Response.Status);
            }
        });
        await socket.ConnectAsync(fake.Token);
        int batches = 0;
        async Task ProcessAsync(IReadOnlyList<EnvelopeResponse> deliveries, CancellationToken token)
        {
            batches++;
            Assert.HasCount(1, deliveries);
            var incoming = batches == 1
                ? ((EnvelopeResponse.Parsed)deliveries[0]).Delivery : ((EnvelopeResponse.Unparseable)deliveries[0]).Delivery;
            await incoming.AcknowledgeAsync(200, token);
        }
        var timeout = TimeSpan.FromSeconds(5);
        Assert.IsTrue(await socket.ReadMessageBatchAsync(1, timeout, ProcessAsync, fake.Token));
        Assert.IsTrue(await socket.ReadMessageBatchAsync(1, timeout, ProcessAsync, fake.Token));
        Assert.IsFalse(await socket.ReadMessageBatchAsync(1, timeout, ProcessAsync, fake.Token));
        Assert.AreEqual(2, batches);
        Assert.AreEqual(1, connections);
        await server;
    }

    /// <summary>Provides the runner's cancellation token to waiting test operations.</summary>
    public TestContext TestContext { get; set; } = null!;

    internal static SignalWebSocket OpenChat(LocalSignalWebSocket fake, bool authenticated, IHealthMonitor? monitor = null) =>
        new(token => ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions
        {
            Credentials = authenticated ? new SignalCredentials("device", "secret") : null,
        }, NetworkOptions(fake), token), authenticated, monitor);

    internal static SignalNetworkOptions NetworkOptions(LocalSignalWebSocket fake) =>
        new() { Tls = fake.Trust, UseDnsOverHttps = false, UseIpv6 = false };

    internal static async Task<WebSocketRequestMessage> ReadRequestAsync(WebSocket socket, CancellationToken token) =>
        WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(socket, token)).Request;

    internal static async Task ReplyAsync(WebSocket socket, WebSocketRequestMessage request, uint status, string? json,
        CancellationToken token, params string[] headers)
    {
        var response = new WebSocketResponseMessage { Id = request.Id, Status = status };
        if (json is not null)
        {
            response.Body = ByteString.CopyFromUtf8(json);
            response.Headers.Add("content-type: application/json");
        }
        response.Headers.Add(headers);
        var frame = new WebSocketMessage { Type = WebSocketMessage.Types.Type.Response, Response = response };
        await socket.SendAsync(frame.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);
    }

    internal static async Task PushAsync(WebSocket socket, string path, ulong id, ByteString body, CancellationToken token)
    {
        var frame = new WebSocketMessage
        {
            Type = WebSocketMessage.Types.Type.Request,
            Request = new WebSocketRequestMessage { Verb = "PUT", Path = path, Id = id, Body = body }
        };
        await socket.SendAsync(frame.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);
    }

    private sealed class Monitor : IHealthMonitor
    {
        internal TaskCompletionSource<(ulong, bool)> Timestamp { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource<string[]> Alerts { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool KeepAlive { get; private set; }
        internal int Error { get; private set; }

        public void OnKeepAliveResponse(long sentTimestamp, bool identified) => KeepAlive = sentTimestamp > 0 && identified;
        public void OnMessageError(int status, bool identified) => Error = identified ? status : -1;
        public void OnReceivedAlerts(IReadOnlyList<string> alerts, bool identified) => Alerts.TrySetResult(alerts.ToArray());
        public void OnServerTimestamp(ulong timestamp, bool identified) => Timestamp.TrySetResult((timestamp, identified));
    }
}
