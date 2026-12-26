// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/registration.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class RegistrationServiceTests
{
    /// <summary>Checks exact create and resume frames, including a captcha on the same connection.</summary>
    [TestMethod]
    [DataRow("create")]
    [DataRow("resume")]
    [DataRow("resume with captcha")]
    public async Task OriginalRegistrationWorkflow(string scenario)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new FakeTimeProvider();
        var endpoint = new RegistrationTransport();
        int connections = 0;
        await using var registration = new RegistrationService(_ =>
        {
            Assert.AreEqual(1, ++connections);
            return Task.FromResult(endpoint.Connect(clock));
        }, clock);
        bool create = scenario == "create";
        string id = create ? "sessionId" : "abcabc";
        string path = "/v1/verification/session" + (create ? "" : "/" + id);
        Task<RegistrationSession> start = create
            ? registration.CreateSessionAsync(E164.Parse("+18005550101"), cancellationToken: limit.Token)
            : registration.ResumeSessionAsync(new RegistrationSessionId(id), limit.Token);
        var first = await endpoint.TakeRequestAsync(limit.Token);
        AssertOriginalRegistrationFrame(first, 0, create ? "POST" : "GET", path,
            create ? """{"number":"+18005550101"}""" : null);
        endpoint.Reply(first, $$"""{"id":"{{id}}","allowedToRequestCode":true,"verified":false}""");
        var session = await start;
        Assert.AreSame(session, registration.Session);
        CheckOriginalSession(session, id, allowed: true);
        if (scenario == "resume with captcha")
        {
            Task<RegistrationSession> captcha = registration.SubmitCaptchaAsync("captcha value", limit.Token);
            var second = await endpoint.TakeRequestAsync(limit.Token);
            AssertOriginalRegistrationFrame(second, 1, "PATCH", path, """{"captcha":"captcha value"}""");
            endpoint.Reply(second, """{"id":"abcabc","allowedToRequestCode":true,"verified":true}""");
            var verified = await captcha;
            Assert.AreSame(verified, registration.Session);
            CheckOriginalSession(verified, id, allowed: true, verified: true);
        }
    }

    /// <summary>Refreshes the cached state from the four original failed code replies.</summary>
    [TestMethod]
    public async Task OriginalRegistrationErrorState()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new FakeTimeProvider();
        var endpoint = new RegistrationTransport();
        await using var registration = new RegistrationService(_ => Task.FromResult(endpoint.Connect(clock)), clock);
        Task<RegistrationSession> resume = registration.ResumeSessionAsync(new RegistrationSessionId("abcabc"), limit.Token);
        var first = await endpoint.TakeRequestAsync(limit.Token);
        AssertOriginalRegistrationFrame(first, 0, "GET", "/v1/verification/session/abcabc", null);
        endpoint.Reply(first, """{"id":"abcabc"}""");
        CheckOriginalSession(await resume, "abcabc");

        await CheckErrorAsync(1, 418, true, """{"nextSms":42}""", RegistrationError.SendFailed, nextSms: 42);
        await CheckErrorAsync(2, 409, false, """{"nextVerificationAttempt":37}""",
            RegistrationError.NotReadyForVerification, nextAttempt: 37);
        await CheckErrorAsync(3, 429, true, """{"nextSms":99}""", null, nextSms: 99);
        await CheckErrorAsync(4, 429, false, """{"nextVerificationAttempt":11}""", null, nextAttempt: 11);

        async Task CheckErrorAsync(ulong id, uint status, bool requestCode, string body, RegistrationError? expected,
            uint? nextSms = null, uint? nextAttempt = null)
        {
            Task<RegistrationSession> pending = requestCode
                ? registration.RequestVerificationCodeAsync(VerificationTransport.Sms, "libsignal test", cancellationToken: limit.Token)
                : registration.SubmitVerificationCodeAsync("123456", limit.Token);
            var request = await endpoint.TakeRequestAsync(limit.Token);
            AssertOriginalRegistrationFrame(request, id, requestCode ? "POST" : "PUT", "/v1/verification/session/abcabc/code",
                requestCode ? """{"transport":"sms","client":"libsignal test"}""" : """{"code":"123456"}""");
            endpoint.Reply(request, body, status, status == 429 ? "retry-after: 60" : null);
            var error = await Assert.ThrowsExactlyAsync<RegistrationException>(() => pending);
            Assert.AreEqual(expected, error.Error);
            Assert.AreEqual(status == 429 ? ChatFailureKind.RetryLater : ChatFailureKind.ServiceSpecific, error.Kind);
            Assert.AreEqual(status == 429 ? 60UL : (ulong?)null, error.RetryAfterSeconds);
            Assert.IsNotNull(error.Session);
            Assert.AreSame(error.Session, registration.Session);
            CheckOriginalSession(error.Session, "abcabc", nextSms: nextSms, nextAttempt: nextAttempt);
        }
    }

    /// <summary>Checks temporary PNI key signatures and ID ranges on the account recovery request.</summary>
    [TestMethod]
    public async Task OriginalTemporaryPniSignatures()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new FakeTimeProvider();
        var endpoint = new RegistrationTransport();
        await using var registration = new RegistrationService(_ => Task.FromResult(endpoint.Connect(clock)), clock);
        var expected = System.Text.Json.Nodes.JsonNode.Parse(AccountRequest)!.AsObject();
        var keys = ReadReferenceRegistrationKeys(expected, "aci");
        var attributes = new RegistrationAccountAttributes(123, new byte[16]) { RecoveryPassword = "recovery"u8.ToArray() };
        Task<RegistrationAccount> pending = registration.RegisterAccountAsync(
            AccountRegistrationMethod.RecoverAccount(new Aci(new Guid(OriginalAccountId))), attributes,
            keys, OriginalRegistrationPassword, cancellationToken: limit.Token);
        var request = await endpoint.TakeRequestAsync(limit.Token);
        Assert.AreEqual("/v1/registration", request.Path);
        using var document = JsonDocument.Parse(request.Body.Memory);
        JsonElement body = document.RootElement;
        Assert.AreEqual("cmVjb3Zlcnk=", body.GetProperty("recoveryPassword").GetString());
        int registrationId = body.GetProperty("accountAttributes").GetProperty("pniRegistrationId").GetInt32();
        Assert.IsInRange(1, 16_380, registrationId);
        var identity = PublicKey.Deserialize(body.GetProperty("pniIdentityKey").GetBytesFromBase64());
        foreach (string field in new[] { "pniSignedPreKey", "pniPqLastResortPreKey" })
        {
            JsonElement preKey = body.GetProperty(field);
            Assert.IsTrue(identity.VerifySignature(preKey.GetProperty("publicKey").GetBytesFromBase64(),
                preKey.GetProperty("signature").GetBytesFromBase64()));
            Assert.IsLessThan(0xff_ffffu, preKey.GetProperty("keyId").GetUInt32());
        }
        endpoint.Reply(request, NoNumberWithOmissions);
        Assert.AreEqual(new Guid(OriginalAccountId), (await pending).Aci);
    }

    /// <summary>Checks distinct registration, signed prekey and last-resort prekey IDs over two seeded generations.</summary>
    [TestMethod]
    public void OriginalTemporaryPniIdReuse()
    {
        using var random = new RegistrationRandom();
        var first = RegistrationPhoneIdentity.GenerateTemporary(random);
        var second = RegistrationPhoneIdentity.GenerateTemporary(random);
        Assert.AreNotEqual(first.RegistrationId, second.RegistrationId);
        Assert.AreNotEqual(first.Keys.SignedPreKey.KeyId, second.Keys.SignedPreKey.KeyId);
        Assert.AreNotEqual(first.Keys.LastResortPreKey.KeyId, second.Keys.LastResortPreKey.KeyId);
    }

    /// <summary>Rejects empty recovery passwords for numberless creation and recovery before connecting.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalNumberlessRecoveryPassword(bool recover)
    {
        await using var registration = new RegistrationService(_ => throw new AssertFailedException("Should not connect."));
        var expected = System.Text.Json.Nodes.JsonNode.Parse(AccountRequest)!.AsObject();
        var method = recover
            ? AccountRegistrationMethod.RecoverAccount(new Aci(new Guid(OriginalAccountId)))
            : AccountRegistrationMethod.RedeemReceipt(CreateReferenceRegistrationReceipt());
        var error = Assert.ThrowsExactly<ArgumentException>(() =>
            _ = registration.RegisterAccountAsync(method, new RegistrationAccountAttributes(123, new byte[16]),
                ReadReferenceRegistrationKeys(expected, "aci"), OriginalRegistrationPassword, skipDeviceTransfer: true));
        Assert.AreEqual("attributes", error.ParamName);
        Assert.Contains("recovery password", error.Message);
    }

    private static void AssertOriginalRegistrationFrame(WebSocketRequestMessage request, ulong id, string verb, string path,
        string? body)
    {
        Assert.AreEqual(id, request.Id);
        Assert.AreEqual(verb, request.Verb);
        Assert.AreEqual(path, request.Path);
        Assert.AreEqual(body is not null, request.HasBody);
        if (body is null)
        {
            Assert.IsEmpty(request.Headers);
            return;
        }
        CollectionAssert.AreEqual(new[] { "content-type: application/json" }, request.Headers);
        Assert.AreEqual(body, Encoding.UTF8.GetString(request.Body.Span));
    }

    private static void CheckOriginalSession(RegistrationSession session, string id, bool allowed = false, bool verified = false,
        uint? nextSms = null, uint? nextAttempt = null)
    {
        Assert.AreEqual(id, session.Id.Value);
        Assert.AreEqual(allowed, session.AllowedToRequestCode);
        Assert.AreEqual(verified, session.Verified);
        Assert.AreEqual(nextSms, session.NextSms);
        Assert.AreEqual(nextAttempt, session.NextVerificationAttempt);
        Assert.IsNull(session.NextCall);
        Assert.IsEmpty(session.RequestedInformation);
    }

    private sealed class RegistrationRandom : RandomNumberGenerator
    {
        private readonly Random random = new(0x5150);

        /// <inheritdoc/>
        public override void GetBytes(byte[] data) => random.NextBytes(data);

        /// <inheritdoc/>
        public override void GetBytes(Span<byte> data) => random.NextBytes(data);
    }
}
