// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/{grpc,ws/registration/error}.rs and rust/net/src/chat/error.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Any = Google.Protobuf.WellKnownTypes.Any;
using Messages = LibSignal.Net.Grpc.Messages;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks Signal's generic chat and registration response error mappings.</summary>
[TestClass]
public sealed class ChatFailureTests
{
    /// <summary>Classifies every canonical gRPC status without authenticated Signal error details.</summary>
    [TestMethod]
    [DataRow(0, null)]
    [DataRow(1, ChatFailureKind.Transport)]
    [DataRow(2, ChatFailureKind.Transport)]
    [DataRow(3, ChatFailureKind.Transport)]
    [DataRow(4, ChatFailureKind.Timeout)]
    [DataRow(5, ChatFailureKind.Transport)]
    [DataRow(6, ChatFailureKind.Transport)]
    [DataRow(7, ChatFailureKind.Transport)]
    [DataRow(8, ChatFailureKind.Transport)]
    [DataRow(9, ChatFailureKind.Transport)]
    [DataRow(10, ChatFailureKind.Transport)]
    [DataRow(11, ChatFailureKind.Transport)]
    [DataRow(12, ChatFailureKind.Transport)]
    [DataRow(13, ChatFailureKind.Transport)]
    [DataRow(14, ChatFailureKind.Closed)]
    [DataRow(15, ChatFailureKind.Transport)]
    [DataRow(16, ChatFailureKind.Transport)]
    public void BareGrpcStatus(int status, ChatFailureKind? expected)
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.TrailingHeaders.TryAddWithoutValidation("grpc-status", status.ToString(CultureInfo.InvariantCulture));
        SignalGrpcException? error = SignalGrpcStatus.GetError(response);
        Assert.AreEqual(expected, error?.Kind);
        if (error is not null)
            Assert.AreEqual(status, error.StatusCode);
    }

    /// <summary>Maps the HTTP intermediary statuses when the gRPC status is absent.</summary>
    [TestMethod]
    [DataRow(200, 2)]
    [DataRow(400, 13)]
    [DataRow(401, 16)]
    [DataRow(403, 7)]
    [DataRow(404, 12)]
    [DataRow(429, 14)]
    [DataRow(500, 2)]
    [DataRow(502, 14)]
    [DataRow(503, 14)]
    [DataRow(504, 14)]
    public void GrpcHttpFallback(int http, int expected)
    {
        using var response = new HttpResponseMessage((HttpStatusCode)http);
        Assert.AreEqual(expected, SignalGrpcStatus.GetError(response)!.StatusCode);
        response.Headers.TryAddWithoutValidation("grpc-status", "4");
        Assert.AreEqual(ChatFailureKind.Timeout, SignalGrpcStatus.GetError(response)!.Kind);
    }

    /// <summary>Uses the first Signal ErrorInfo and rounds RetryInfo delays up to whole seconds.</summary>
    [TestMethod]
    [DataRow("UPGRADE_REQUIRED", "grpc.chat.signal.org", false, ChatFailureKind.ConnectionInvalidated)]
    [DataRow("INVALID_CREDENTIALS", "grpc.chat.signal.org", false, ChatFailureKind.ConnectionInvalidated)]
    [DataRow("BAD_AUTHENTICATION", "grpc.chat.signal.org", false, ChatFailureKind.Unexpected)]
    [DataRow("CONSTRAINT_VIOLATED", "grpc.chat.signal.org", false, ChatFailureKind.Unexpected)]
    [DataRow("UNAVAILABLE", "grpc.chat.signal.org", false, ChatFailureKind.ServerSideError)]
    [DataRow("UNAVAILABLE", "grpc.chat.signal.org", true, ChatFailureKind.RetryLater)]
    [DataRow("RESOURCE_EXHAUSTED", "grpc.chat.signal.org", false, ChatFailureKind.ServerSideError)]
    [DataRow("RESOURCE_EXHAUSTED", "grpc.chat.signal.org", true, ChatFailureKind.RetryLater)]
    [DataRow("GARBAGE", "grpc.chat.signal.org", false, ChatFailureKind.Unexpected)]
    [DataRow("RESOURCE_EXHAUSTED", "other.example", true, ChatFailureKind.Transport)]
    public void SignalErrorDetails(string reason, string domain, bool retry, ChatFailureKind expected)
    {
        static Any Detail(string name, Action<CodedOutputStream> write) => new()
        {
            TypeUrl = $"type.googleapis.com/google.rpc.{name}",
            Value = Encode(write),
        };
        Any unrelated = Detail("ErrorInfo", stream =>
        {
            stream.WriteTag(1, WireFormat.WireType.LengthDelimited);
            stream.WriteString("INVALID_CREDENTIALS");
            stream.WriteTag(2, WireFormat.WireType.LengthDelimited);
            stream.WriteString("different.example");
        });
        Any errorInfo = Detail("ErrorInfo", stream =>
        {
            stream.WriteTag(1, WireFormat.WireType.LengthDelimited);
            stream.WriteString(reason);
            stream.WriteTag(2, WireFormat.WireType.LengthDelimited);
            stream.WriteString(domain);
        });
        ByteString status = Encode(stream =>
        {
            stream.WriteTag(1, WireFormat.WireType.Varint);
            stream.WriteInt32(13);
            stream.WriteTag(3, WireFormat.WireType.LengthDelimited);
            stream.WriteMessage(unrelated);
            stream.WriteTag(3, WireFormat.WireType.LengthDelimited);
            stream.WriteMessage(errorInfo);
            if (retry)
            {
                stream.WriteTag(3, WireFormat.WireType.LengthDelimited);
                stream.WriteMessage(Detail("RetryInfo", value =>
                {
                    value.WriteTag(1, WireFormat.WireType.LengthDelimited);
                    value.WriteMessage(new Duration { Seconds = 42, Nanos = 1 });
                }));
            }
        });
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.TrailingHeaders.TryAddWithoutValidation("grpc-status", "13");
        response.TrailingHeaders.TryAddWithoutValidation("grpc-status-details-bin", status.ToBase64().TrimEnd('='));
        SignalGrpcException error = SignalGrpcStatus.GetError(response)!;
        Assert.AreEqual(expected, error.Kind);
        Assert.AreEqual(expected == ChatFailureKind.RetryLater ? 43U : (uint?)null, error.RetryAfterSeconds);
    }

    /// <summary>Finds the Signal error detail among unrelated entries and preserves its typed payload.</summary>
    [TestMethod]
    public void ExtractSignalErrorDetail()
    {
        var unknown = new Any { TypeUrl = "test.signal.org/RandomTestingTypeToIgnore" };
        Any unrelated = GrpcErrorInfo("something else", "nonexistent.signal.org");
        Any signal = GrpcErrorInfo("example failure");
        SignalGrpcException error = RichGrpcError([unknown, unrelated, signal]);
        Assert.AreEqual(3, error.StatusCode);
        Assert.AreEqual(ChatFailureKind.Unexpected, error.Kind);
        Assert.AreEqual("example failure", error.ServerReason);
        CollectionAssert.AreEqual(new[] { unknown, unrelated, signal }, new List<Any>(error.Details));
    }

    /// <summary>Uses transport status when the server omits its domain-specific error detail.</summary>
    [TestMethod]
    [DataRow("no status details")]
    [DataRow("empty status details")]
    [DataRow("unrelated details")]
    public void MissingSignalErrorDetail(string scenario)
    {
        Any[]? details = scenario switch
        {
            "no status details" => null,
            "unrelated details" => [new Any { TypeUrl = "test.signal.org/RandomTestingTypeToIgnore" },
                GrpcErrorInfo("something else", "nonexistent.signal.org")],
            _ => [],
        };
        SignalGrpcException error = RichGrpcError(details);
        Assert.AreEqual(3, error.StatusCode);
        Assert.AreEqual(ChatFailureKind.Transport, error.Kind);
        Assert.IsNull(error.ServerReason);
    }

    /// <summary>Rounds the first retry detail up and distinguishes a missing delay from zero seconds.</summary>
    [TestMethod]
    [DataRow("RESOURCE_EXHAUSTED")]
    [DataRow("UNAVAILABLE")]
    public void FirstRetryDetail(string reason)
    {
        Any info = GrpcErrorInfo(reason);
        Any second = RetryInfo(new Duration { Seconds = 20, Nanos = 5 });
        SignalGrpcException retry = RichGrpcError([info, RetryInfo(new Duration { Seconds = 10, Nanos = 2 }), second]);
        Assert.AreEqual(ChatFailureKind.RetryLater, retry.Kind);
        Assert.AreEqual(11U, retry.RetryAfterSeconds);

        SignalGrpcException missing = RichGrpcError([info, RetryInfo(null)]);
        Assert.AreEqual(ChatFailureKind.ServerSideError, missing.Kind);
        Assert.IsNull(missing.RetryAfterSeconds);

        SignalGrpcException firstWithoutDelay = RichGrpcError([info, RetryInfo(null), second]);
        Assert.AreEqual(ChatFailureKind.ServerSideError, firstWithoutDelay.Kind);
        Assert.IsNull(firstWithoutDelay.RetryAfterSeconds);
    }

    /// <summary>Clamps the rounded duration after combining its seconds and nanoseconds.</summary>
    [TestMethod]
    [DataRow((long)uint.MaxValue + 1, -1_000_000_000, uint.MaxValue)]
    [DataRow(long.MaxValue, int.MaxValue, uint.MaxValue)]
    [DataRow(long.MinValue, int.MinValue, 0U)]
    [DataRow(-1L, 1_000_000_001, 1U)]
    [DataRow(0L, 0, 0U)]
    public void RetryDelayBounds(long seconds, int nanos, uint expected)
    {
        SignalGrpcException error = RichGrpcError([GrpcErrorInfo("RESOURCE_EXHAUSTED"),
            RetryInfo(new Duration { Seconds = seconds, Nanos = nanos })]);
        Assert.AreEqual(ChatFailureKind.RetryLater, error.Kind);
        Assert.AreEqual(expected, error.RetryAfterSeconds);
    }

    /// <summary>Includes only field names from the first decodable constraint detail in the exception message.</summary>
    [TestMethod]
    public void ConstraintViolationFieldNames()
    {
        static ByteString Violation(string field, bool localized) => Encode(stream =>
        {
            WriteString(stream, 1, field);
            WriteString(stream, 2, "POISON");
            WriteString(stream, 3, "POISON");
            if (localized)
            {
                stream.WriteTag(4, WireFormat.WireType.LengthDelimited);
                stream.WriteBytes(Encode(message =>
                {
                    WriteString(message, 1, "en-US");
                    WriteString(message, 2, "POISON");
                }));
            }
        });

        static Any BadRequest(params ByteString[] violations) => new()
        {
            TypeUrl = "type.googleapis.com/google.rpc.BadRequest",
            Value = Encode(stream =>
            {
                foreach (ByteString violation in violations)
                {
                    stream.WriteTag(1, WireFormat.WireType.LengthDelimited);
                    stream.WriteBytes(violation);
                }
            }),
        };

        Any info = GrpcErrorInfo("CONSTRAINT_VIOLATED");
        var malformed = new Any { TypeUrl = "type.googleapis.com/google.rpc.BadRequest", Value = ByteString.CopyFrom([10, 4, 10]) };
        SignalGrpcException error = RichGrpcError([info, malformed, BadRequest(Violation("fooField", true), Violation("barField", false)),
            BadRequest(Violation("POISON", false))]);
        Assert.AreEqual(ChatFailureKind.Unexpected, error.Kind);
        Assert.AreEqual("CONSTRAINT_VIOLATED for fields fooField, barField", error.Message);
        Assert.AreEqual("CONSTRAINT_VIOLATED", RichGrpcError([info, BadRequest()]).Message);
    }

    /// <summary>Preserves the challenge token, recognized options and optional delay from protobuf.</summary>
    [TestMethod]
    [DataRow("", new int[0], null, true)]
    [DataRow("abc", new int[0], null, true)]
    [DataRow("abc", new int[0], 3UL, true)]
    [DataRow("abc", new int[] { 2, 1 }, null, true)]
    [DataRow("abc", new int[] { 2, 1, 0 }, null, false)]
    [DataRow("abc", new int[] { 1, 50, 2 }, null, false)]
    public void GrpcRateLimitChallenge(string token, int[] options, ulong? retry, bool valid)
    {
        var challenge = new Messages.ChallengeRequired { Token = token };
        foreach (int option in options)
            challenge.ChallengeOptions.Add((Messages.ChallengeRequired.Types.ChallengeType)option);
        if (retry is { } delay)
            challenge.RetryAfterSeconds = delay;

        if (!valid)
        {
            Assert.AreEqual("Invalid rate limit challenge.",
                Assert.ThrowsExactly<InvalidDataException>(() => ChatConnection.ReadRateLimitChallenge(challenge)).Message);
            return;
        }

        var result = ChatConnection.ReadRateLimitChallenge(challenge);
        Assert.AreEqual(ChatFailureKind.Challenge, result.Kind);
        Assert.AreEqual(token, result.Challenge.Token);
        Assert.AreEqual(retry.HasValue, result.Challenge.HasRetryAfterSeconds);
        Assert.AreEqual(retry.GetValueOrDefault(), result.Challenge.RetryAfterSeconds);
        CollectionAssert.AreEqual(options, result.Challenge.ChallengeOptions.Select(option => (int)option).ToArray());
    }

    /// <summary>Recognizes registration failures according to the particular session operation.</summary>
    [TestMethod]
    [DataRow("GET", false, 400, RegistrationError.InvalidSessionId)]
    [DataRow("GET", false, 404, RegistrationError.SessionNotFound)]
    [DataRow("PATCH", false, 403, RegistrationError.UpdateRejected)]
    [DataRow("PATCH", false, 404, null)]
    [DataRow("POST", false, 409, null)]
    [DataRow("POST", true, 400, RegistrationError.InvalidSessionId)]
    [DataRow("POST", true, 404, RegistrationError.SessionNotFound)]
    [DataRow("POST", true, 409, RegistrationError.NotReadyForVerification)]
    [DataRow("POST", true, 418, RegistrationError.SendFailed)]
    [DataRow("POST", true, 440, null)]
    [DataRow("PUT", true, 400, RegistrationError.InvalidSessionId)]
    [DataRow("PUT", true, 404, RegistrationError.SessionNotFound)]
    [DataRow("PUT", true, 409, RegistrationError.NotReadyForVerification)]
    [DataRow("PUT", true, 418, null)]
    public void RegistrationSessionStatus(string verb, bool code, int status, RegistrationError? expected)
    {
        var exception = RegistrationErrors.ForSession(new ChatResponse(status, null, [], null), null,
            new HttpMethod(verb), code);
        Assert.AreEqual(expected, exception.Error);
    }

    /// <summary>Recognizes registration account errors and the method-specific meaning of a 401.</summary>
    [TestMethod]
    [DataRow("sessionId", 400, RegistrationError.RequestRejected)]
    [DataRow("sessionId", 401, RegistrationError.InvalidSession)]
    [DataRow("receiptCredentialPresentation", 401, RegistrationError.InvalidReceipt)]
    [DataRow("recoveryPassword", 401, null)]
    [DataRow("sessionId", 403, RegistrationError.RecoveryVerificationFailed)]
    [DataRow("sessionId", 409, RegistrationError.DeviceTransferPossible)]
    [DataRow("sessionId", 423, null)]
    [DataRow("sessionId", 441, RegistrationError.OneTimePasswordRequired)]
    public void RegistrationAccountStatus(string method, int status, RegistrationError? expected) =>
        Assert.AreEqual(expected, RegistrationErrors.ForAccount(new ChatResponse(status, null, [], null), method).Error);

    /// <summary>Requires the confirmation header before interpreting upgrade status and retry metadata as a server rejection.</summary>
    [TestMethod]
    [DataRow(403, true, false, ChatFailureKind.DeviceDeregistered)]
    [DataRow(499, true, false, ChatFailureKind.AppExpired)]
    [DataRow(499, false, false, ChatFailureKind.Transport)]
    [DataRow(499, true, true, ChatFailureKind.RetryLater)]
    [DataRow(499, false, true, ChatFailureKind.Transport)]
    public void UpgradeStatus(int status, bool confirmed, bool retry, ChatFailureKind expected)
    {
        var headers = new Dictionary<string, IEnumerable<string>>();
        if (confirmed)
            headers.Add("x-signal-timestamp", ["42"]);
        if (retry)
            headers.Add("retry-after", ["42"]);
        var error = new SignalUpgradeException((HttpStatusCode)status, headers, new IOException(), requireConfirmation: true);
        Assert.AreEqual(expected, error.Kind);
    }

    /// <summary>Checks which confirmed HTTP upgrade failures stop route racing and penalize the service.</summary>
    [TestMethod]
    [DataRow(400, true, null, true, false)]
    [DataRow(401, true, null, true, false)]
    [DataRow(403, true, null, true, false)]
    [DataRow(429, true, null, true, true)]
    [DataRow(499, true, null, true, true)]
    [DataRow(500, true, null, false, false)]
    [DataRow(508, true, null, true, true)]
    [DataRow(403, true, "42", true, true)]
    [DataRow(500, true, "0", true, true)]
    [DataRow(500, true, "-1", false, false)]
    [DataRow(500, true, "4294967296", false, false)]
    [DataRow(429, false, null, false, false)]
    [DataRow(508, false, "42", false, false)]
    public void UpgradeOutcomeClassification(int status, bool confirmed, string? retry, bool fatal, bool backoff)
    {
        var headers = new Dictionary<string, IEnumerable<string>>();
        if (confirmed)
            headers.Add("X-Signal-Timestamp", ["42"]);
        if (retry is not null)
            headers.Add("Retry-After", [retry]);
        var error = new SignalUpgradeException((HttpStatusCode)status, headers, new IOException(), requireConfirmation: true);
        Assert.AreEqual(confirmed, error.IsServerRejection);
        Assert.AreEqual(fatal, error.IsFatal);
        Assert.AreEqual(backoff, error.CoolsDownService);
    }

    /// <summary>Parses well-formed registration lock, delivery failure and challenge bodies.</summary>
    [TestMethod]
    public void RegistrationErrorBodies()
    {
        ChatResponse Response(int status, string json) =>
            new(status, null, ["content-type: application/json", "retry-after: 31"], Encoding.UTF8.GetBytes(json));
        var locked = RegistrationErrors.ForAccount(Response(423, """{"timeRemaining":1234,"svr2Credentials":null}"""), "sessionId");
        Assert.AreEqual(RegistrationError.RegistrationLock, locked.Error);
        Assert.AreEqual(1234UL, locked.RegistrationLock!.TimeRemainingMilliseconds);
        Assert.IsNull(locked.RegistrationLock.Svr2Credentials);
        var delivery = RegistrationErrors.ForSession(Response(440, """{"reason":"blocked","permanentFailure":true}"""),
            null, HttpMethod.Post, verificationCode: true);
        Assert.AreEqual(new VerificationCodeDeliveryFailure("blocked", true), delivery.DeliveryFailure);
        var challenge = RegistrationErrors.ForAccount(Response(428, """{"token":"abc","options":["pushChallenge","captcha"]}"""), "sessionId");
        Assert.AreEqual(ChatFailureKind.Challenge, challenge.Kind);
        Assert.AreEqual("abc", challenge.Challenge!.Token);
        Assert.AreEqual(31UL, challenge.Challenge.RetryAfterSeconds);
        Assert.AreEqual(ChatFailureKind.Unexpected, RegistrationErrors.ForAccount(
            Response(428, """{"token":"abc","options":["unknown"]}"""), "sessionId").Kind);
    }

    private static Any GrpcErrorInfo(string reason, string domain = "grpc.chat.signal.org") => new()
    {
        TypeUrl = "type.googleapis.com/google.rpc.ErrorInfo",
        Value = Encode(stream =>
        {
            WriteString(stream, 1, reason);
            WriteString(stream, 2, domain);
        }),
    };

    private static Any RetryInfo(Duration? duration) => new()
    {
        TypeUrl = "type.googleapis.com/google.rpc.RetryInfo",
        Value = duration is null ? ByteString.Empty : Encode(stream =>
        {
            stream.WriteTag(1, WireFormat.WireType.LengthDelimited);
            stream.WriteMessage(duration);
        }),
    };

    private static SignalGrpcException RichGrpcError(Any[]? details)
    {
        using var response = new HttpResponseMessage(HttpStatusCode.OK);
        response.TrailingHeaders.TryAddWithoutValidation("grpc-status", "3");
        if (details is not null)
        {
            ByteString status = Encode(stream =>
            {
                stream.WriteTag(1, WireFormat.WireType.Varint);
                stream.WriteInt32(3);
                WriteString(stream, 2, "bad arg (inner)");
                foreach (Any detail in details)
                {
                    stream.WriteTag(3, WireFormat.WireType.LengthDelimited);
                    stream.WriteMessage(detail);
                }
            });
            response.TrailingHeaders.TryAddWithoutValidation("grpc-status-details-bin", status.ToBase64().TrimEnd('='));
        }
        return SignalGrpcStatus.GetError(response)!;
    }

    private static void WriteString(CodedOutputStream stream, int field, string value)
    {
        stream.WriteTag(field, WireFormat.WireType.LengthDelimited);
        stream.WriteString(value);
    }

    private static ByteString Encode(Action<CodedOutputStream> write)
    {
        using var bytes = new MemoryStream();
        using var stream = new CodedOutputStream(bytes, leaveOpen: true);
        write(stream);
        stream.Flush();
        return ByteString.CopyFrom(bytes.ToArray());
    }
}
