// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/registration/session_id.rs and rust/net/chat/src/ws/registration/{request,error}.rs tests
// (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises session ID validation and registration requests over localhost.</summary>
[TestClass]
public sealed partial class RegistrationServiceTests
{
    /// <summary>Preserves the upstream URL path character set for session IDs.</summary>
    [TestMethod]
    [DataRow("abc", true)]
    [DataRow("with space", false)]
    [DataRow("with-hyphen", true)]
    [DataRow("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", true)]
    [DataRow("reserved:@$&", true)]
    [DataRow("id%2Fslash", false)]
    [DataRow("id/slash", false)]
    [DataRow("id?query", false)]
    public void SessionId(string value, bool valid)
    {
        if (valid)
            Assert.AreEqual(value, new RegistrationSessionId(value).Value);
        else
            Assert.ThrowsExactly<FormatException>(() => new RegistrationSessionId(value));
    }

    /// <summary>Redacts the session ID in diagnostic output.</summary>
    [TestMethod]
    public void RedactedSessionId()
    {
        Assert.AreEqual("so[REDACTED 22]", new RegistrationSessionId("somewhat-long-session-id").ToString());
        Assert.AreEqual("id", new RegistrationSessionId("id").ToString());
    }

    /// <summary>Keeps registration lock duration and credential presence in diagnostics without exposing credentials.</summary>
    [TestMethod]
    [DataRow(false, "RegistrationLockInfo { TimeRemainingMilliseconds = 1000, Svr2Credentials =  }")]
    [DataRow(true, "RegistrationLockInfo { TimeRemainingMilliseconds = 1000, Svr2Credentials = LibSignal.Net.EnclaveAuth }")]
    public void RegistrationLockRedactsCredentials(bool includesCredentials, string expected)
    {
        EnclaveAuth? credentials = includesCredentials ? new EnclaveAuth("secret-username", "secret-password") : null;
        string diagnostic = new RegistrationLockInfo(1000, credentials).ToString();
        Assert.AreEqual(expected, diagnostic);
        Assert.DoesNotContain("secret-username", diagnostic);
        Assert.DoesNotContain("secret-password", diagnostic);
    }

    /// <summary>Creates a session, recovers state from a rate-limit response, then submits a verification code.</summary>
    [TestMethod]
    public async Task SessionLifecycle()
    {
        using var fake = new LocalSignalWebSocket();
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var create = await ReceiveAsync(socket, token);
            Assert.AreEqual("POST", create.Verb);
            Assert.AreEqual("/v1/verification/session", create.Path);
            using (var json = JsonDocument.Parse(create.Body.Memory))
            {
                JsonElement body = json.RootElement;
                Assert.AreEqual("+18005550101", body.GetProperty("number").GetString());
                Assert.AreEqual("apn", body.GetProperty("pushTokenType").GetString());
                Assert.AreEqual("someToken", body.GetProperty("pushToken").GetString());
                Assert.AreEqual("310", body.GetProperty("mcc").GetString());
                Assert.AreEqual("260", body.GetProperty("mnc").GetString());
            }
            await ReplyAsync(socket, create.Id, 200,
                """{"id":"test_id","allowedToRequestCode":true,"requestedInformation":["captcha"]}""", token);

            var code = await ReceiveAsync(socket, token);
            Assert.AreEqual("POST", code.Verb);
            Assert.AreEqual("/v1/verification/session/test_id/code", code.Path);
            CollectionAssert.Contains(code.Headers, "accept-language: en");
            using (var json = JsonDocument.Parse(code.Body.Memory))
                Assert.AreEqual("sms", json.RootElement.GetProperty("transport").GetString());
            await ReplyAsync(socket, code.Id, 429, """{"nextSms":42}""", token, "retry-after: 43");

            var verify = await ReceiveAsync(socket, token);
            Assert.AreEqual("PUT", verify.Verb);
            Assert.AreEqual("/v1/verification/session/test_id/code", verify.Path);
            using (var json = JsonDocument.Parse(verify.Body.Memory))
                Assert.AreEqual("004201", json.RootElement.GetProperty("code").GetString());
            await ReplyAsync(socket, verify.Id, 200, """{"id":"test_id","verified":true}""", token);
        });
        int attempts = 0;
        await using var registration = new RegistrationService(token =>
        {
            if (++attempts == 1)
                return Task.FromException<ChatConnection>(new IOException("Transient local failure."));
            return ChatConnection.ConnectAsync(fake.Uri, new ChatConnectionOptions(), new SignalNetworkOptions
            {
                Tls = fake.Trust, UseDnsOverHttps = false,
            }, token);
        });
        var session = await registration.CreateSessionAsync(E164.Parse("+18005550101"),
            new RegistrationPushToken(RegistrationPushTokenType.Apn, "someToken"), "310", "260", fake.Token);
        Assert.AreEqual(2, attempts);
        Assert.IsTrue(session.AllowedToRequestCode);
        Assert.HasCount(1, session.RequestedInformation);

        var limit = await Assert.ThrowsExactlyAsync<RegistrationException>(() =>
            registration.RequestVerificationCodeAsync(VerificationTransport.Sms, "desktop", "en", fake.Token));
        Assert.AreEqual(43UL, limit.RetryAfterSeconds);
        Assert.AreEqual(42U, limit.Session!.NextSms);
        Assert.AreSame(limit.Session, registration.Session);

        Assert.IsTrue((await registration.SubmitVerificationCodeAsync("004201", fake.Token)).Verified);
        await server;
    }

    /// <summary>Registers using the verified session and installs both ACI and PNI keys.</summary>
    [TestMethod]
    public async Task RegisterWithSession()
    {
        using var fake = new LocalSignalWebSocket();
        var key = PrivateKey.Generate().GetPublicKey();
        var registrationKey = new RegistrationPreKey(23, new byte[] { 1, 2 }, new byte[] { 3, 4 });
        var keys = new RegistrationKeys(key, registrationKey, registrationKey);
        Task server = fake.RunAsync(async (ssl, request, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            var message = await ReceiveAsync(socket, token);
            Assert.AreEqual("POST", message.Verb);
            Assert.AreEqual("/v1/registration", message.Path);
            CollectionAssert.Contains(message.Headers, "authorization: Basic KzE4MDA1NTUwMTAxOnBhc3M=");
            using var json = JsonDocument.Parse(message.Body.Memory);
            JsonElement body = json.RootElement;
            Assert.AreEqual("test_id", body.GetProperty("sessionId").GetString());
            Assert.AreEqual(Convert.ToBase64String(key.Serialize()), body.GetProperty("aciIdentityKey").GetString());
            Assert.AreEqual("AQI=", body.GetProperty("pniSignedPreKey").GetProperty("publicKey").GetString());
            Assert.AreEqual("AwQ=", body.GetProperty("pniPqLastResortPreKey").GetProperty("signature").GetString());
            JsonElement attributes = body.GetProperty("accountAttributes");
            Assert.AreEqual(22, attributes.GetProperty("pniRegistrationId").GetInt32());
            Assert.AreEqual(11, attributes.GetProperty("registrationId").GetInt32());
            Assert.IsFalse(attributes.GetProperty("fetchesMessages").GetBoolean());
            Assert.IsTrue(attributes.GetProperty("capabilities").GetProperty("storage").GetBoolean());
            Assert.AreEqual("push", body.GetProperty("pushToken").GetProperty("gcmRegistrationId").GetString());
            await ReplyAsync(socket, message.Id, 200,
                """{"uuid":"00000000-0000-0000-0000-000000000033","storageCapable":true,"reregistration":false}""", token);
        });
        await using var registration = new RegistrationService(token => ChatConnection.ConnectAsync(fake.Uri,
            new ChatConnectionOptions(), new SignalNetworkOptions { Tls = fake.Trust }, token));
        var method = AccountRegistrationMethod.FromSession(E164.Parse("+18005550101"), new RegistrationSessionId("test_id"));
        var result = await registration.RegisterAccountAsync(method,
            new RegistrationAccountAttributes(11, new byte[16]) { Capabilities = ["storage"] },
            keys, "pass", new RegistrationPhoneIdentity(22, keys), new RegistrationPushToken(RegistrationPushTokenType.Fcm, "push"),
            cancellationToken: fake.Token);
        Assert.AreEqual(new Guid("00000000-0000-0000-0000-000000000033"), result.Aci);
        Assert.IsTrue(result.StorageCapable);
        await server;
    }

    private static async Task<WebSocketRequestMessage> ReceiveAsync(WebSocket socket, CancellationToken token) =>
        WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(socket, token)).Request;

    private static Task ReplyAsync(WebSocket socket, ulong id, uint status, string body, CancellationToken token, params string[] headers)
    {
        var response = new WebSocketResponseMessage { Status = status, Id = id, Body = ByteString.CopyFromUtf8(body) };
        response.Headers.Add("content-type: application/json");
        response.Headers.AddRange(headers);
        return socket.SendAsync(new WebSocketMessage
        {
            Type = WebSocketMessage.Types.Type.Response,
            Response = response,
        }.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token).AsTask();
    }
}
