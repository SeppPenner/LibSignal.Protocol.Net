// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat.rs and rust/net/src/ws.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises response parsing and service-confirmation classification.</summary>
[TestClass]
public sealed class ChatResponseTransportReferenceTests
{
    /// <summary>Parses both original payload presence variants and the case-insensitive Host header.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void OriginalChatResponseEnvelope(bool includesBody)
    {
        var wire = new WebSocketResponseMessage { Status = 200, Headers = { "HOST: char.signal.org" } };
        if (includesBody)
            wire.Body = ByteString.CopyFromUtf8("content");
        var response = ChatConnection.ParseResponse(wire);
        Assert.AreEqual(200, response.StatusCode);
        Assert.IsNull(response.Message);
        Assert.AreEqual(includesBody, response.Body.HasValue);
        if (includesBody)
            CollectionAssert.AreEqual("content"u8.ToArray(), response.Body!.Value.ToArray());
        CollectionAssert.AreEqual(new[] { "char.signal.org" }, response.GetHeaderValues("host").ToArray());
    }

    /// <summary>Preserves the original duplicate values, trims whitespace and keeps an explicitly empty header.</summary>
    [TestMethod]
    public void OriginalChatResponseHeaderValues()
    {
        var response = ChatConnection.ParseResponse(new WebSocketResponseMessage
        {
            Status = 200, Headers = { "forwarded: 1.1.1.1", "forwarded: 2.2.2.2", "host:  chat.signal.org ", "user-agent: " },
        });
        CollectionAssert.AreEqual(new[] { "" }, response.GetHeaderValues("User-Agent").ToArray());
        CollectionAssert.AreEqual(new[] { "chat.signal.org" }, response.GetHeaderValues("HOST").ToArray());
        CollectionAssert.AreEqual(new[] { "1.1.1.1", "2.2.2.2" }, response.GetHeaderValues("Forwarded").ToArray());
    }

    /// <summary>Rejects each original invalid HTTP status and header-name permutation.</summary>
    [TestMethod]
    [DataRow(1_048_576u, null)]
    [DataRow(9999u, null)]
    [DataRow(null, null)]
    [DataRow(200u, "invalid header")]
    [DataRow(200u, "invalid name: value")]
    [DataRow(200u, "invalid_name : value")]
    [DataRow(200u, " invalid_name: value")]
    public void OriginalInvalidChatResponseEnvelope(uint? status, string? header)
    {
        var wire = new WebSocketResponseMessage();
        if (status.HasValue)
            wire.Status = status.Value;
        if (header is not null)
            wire.Headers.Add(header);
        Assert.AreEqual("Invalid chat response envelope.",
            Assert.ThrowsExactly<InvalidDataException>(() => ChatConnection.ParseResponse(wire)).Message);
    }

    /// <summary>Checks each original HTTP rejection outcome using the configured Signal confirmation header.</summary>
    [TestMethod]
    [DataRow(403, false, false, ChatFailureKind.Transport)]
    [DataRow(403, true, false, ChatFailureKind.DeviceDeregistered)]
    [DataRow(499, true, false, ChatFailureKind.AppExpired)]
    [DataRow(429, true, true, ChatFailureKind.RetryLater)]
    [DataRow(500, true, true, ChatFailureKind.RetryLater)]
    [DataRow(429, false, true, ChatFailureKind.Transport)]
    public async Task OriginalChatHttpUpgradeStatuses(int status, bool confirmsService, bool retry, ChatFailureKind kind)
    {
        using var remote = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        string headers = confirmsService ? SignalServiceEndpoint.ChatConfirmationHeader + ": 1\r\n" : "";
        if (retry)
            headers += "Retry-After: 20\r\n";
        Task server = remote.RunAsync(async (ssl, _, token) =>
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            await ssl.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status} Rejected\r\n{headers}Content-Length: 0\r\n\r\n"), token);
        });
        var error = await Assert.ThrowsExactlyAsync<SignalUpgradeException>(() => ChatConnection.ConnectCoreAsync(remote.Uri,
            new ChatConnectionOptions(), new SignalNetworkOptions
            {
                TimeProvider = clock, Tls = remote.Trust, UseIpv6 = false, UseDnsOverHttps = false,
            }, [], useHttp2: false, remote.Token, requireConfirmation: true));
        Assert.AreEqual((HttpStatusCode)status, error.StatusCode);
        Assert.AreEqual(confirmsService, error.IsServerRejection);
        Assert.AreEqual(kind, error.Kind);
        Assert.AreEqual(retry && confirmsService ? 20ul : (ulong?)null, error.RetryAfterSeconds);
        Assert.AreEqual(DateTimeOffset.UnixEpoch.AddSeconds(1), error.ReceivedAt);
        await server;
    }

    /// <summary>Distinguishes I/O failures from 400 replies in both original confirmation modes.</summary>
    [TestMethod]
    [DataRow(false, "I/O")]
    [DataRow(true, "I/O")]
    [DataRow(false, "unconfirmed")]
    [DataRow(true, "unconfirmed")]
    [DataRow(true, "confirmed")]
    public async Task OriginalWebSocketUpgradeClassifications(bool requireConfirmation, string outcome)
    {
        using var remote = new LocalSignalWebSocket();
        var clock = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        Task server = remote.RunWithSocketAsync(async (ssl, tcp, token) =>
        {
            _ = await LocalSignalWebSocket.ReadHeaderAsync(ssl, token);
            if (outcome == "I/O")
            {
                tcp.LingerState = new LingerOption(true, 0);
                tcp.Dispose();
            }
            else
            {
                string header = outcome == "confirmed" ? SignalServiceEndpoint.ChatConfirmationHeader + ": 1\r\n" : "";
                await ssl.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 400 Bad Request\r\n{header}Content-Length: 0\r\n\r\n"), token);
            }
        });
        var settings = new SignalNetworkOptions { TimeProvider = clock, Tls = remote.Trust, UseIpv6 = false, UseDnsOverHttps = false };
        var pending = SignalWebSocket.ConnectAsync(remote.Uri, new SignalSockets(settings, []), settings,
            new Dictionary<string, string>(), remote.Token, requireConfirmation: requireConfirmation);
        if (outcome == "I/O")
        {
            await Assert.ThrowsExactlyAsync<WebSocketException>(() => pending);
        }
        else
        {
            var failure = await Assert.ThrowsExactlyAsync<SignalUpgradeException>(() => pending);
            Assert.AreEqual(HttpStatusCode.BadRequest, failure.StatusCode);
            Assert.AreEqual(!requireConfirmation || outcome == "confirmed", failure.IsServerRejection);
            Assert.AreEqual(DateTimeOffset.UnixEpoch, failure.ReceivedAt);
        }
        await server;
    }
}
