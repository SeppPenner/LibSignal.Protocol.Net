// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/ws.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json.Serialization;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Challenge = LibSignal.Net.Grpc.Messages.ChallengeRequired;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks the response-body rules and whether each request permits a rate-limit challenge.</summary>
[TestClass]
public sealed class ChatResponseReferenceTests
{
    private const string Captcha = """{"token":"zzz","options":["captcha"]}""";

    /// <summary>Checks all status, header, body and rate-limit challenge permutations for an empty reply.</summary>
    [TestMethod]
    [DataRow(200, null, false, null, true, "success")]
    [DataRow(204, null, false, null, true, "success")]
    [DataRow(200, "{}", true, null, true, "content-type")]
    [DataRow(500, null, false, null, true, "server error")]
    [DataRow(503, "{}", true, null, true, "server error")]
    [DataRow(429, null, false, null, true, "429")]
    [DataRow(429, null, false, "5", true, "retry")]
    [DataRow(428, null, false, null, true, "428")]
    [DataRow(428, "{}", true, null, true, "428")]
    [DataRow(428, Captcha, true, null, true, "challenge")]
    [DataRow(428, Captcha, true, "42", true, "challenge")]
    [DataRow(422, null, false, null, true, "server validation")]
    [DataRow(419, null, false, null, true, "419")]
    [DataRow(428, null, false, null, false, "428")]
    [DataRow(428, "{}", true, null, false, "428")]
    [DataRow(428, Captcha, true, null, false, "428")]
    public void OriginalEmptyResponse(int status, string? body, bool json, string? retry, bool allowChallenges, string outcome)
    {
        ChatResponse response = Response(status, body, json, retry);
        void Check() => response.EnsureEmpty(allowChallenges);
        switch (outcome)
        {
            case "success":
                Check();
                break;
            case "content-type":
                StringAssert.Contains(Assert.ThrowsExactly<InvalidDataException>(Check).Message, outcome);
                break;
            case "challenge":
                var challenge = Assert.ThrowsExactly<ChatChallengeException>(Check).Challenge;
                Assert.AreEqual("zzz", challenge.Token);
                CollectionAssert.AreEqual(new[] { Challenge.Types.ChallengeType.Captcha }, challenge.ChallengeOptions);
                Assert.AreEqual(retry is not null, challenge.HasRetryAfterSeconds);
                if (retry is not null)
                    Assert.AreEqual(42u, challenge.RetryAfterSeconds);
                break;
            default:
                var error = Assert.ThrowsExactly<ChatResponseException>(Check);
                Assert.AreSame(response, error.Response);
                if (outcome == "server error")
                    Assert.AreEqual(ChatFailureKind.ServerSideError, error.Kind);
                else if (outcome == "retry")
                {
                    Assert.AreEqual(ChatFailureKind.RetryLater, error.Kind);
                    Assert.AreEqual(5UL, error.RetryAfterSeconds);
                }
                else
                {
                    Assert.AreEqual(ChatFailureKind.Unexpected, error.Kind);
                    StringAssert.Contains(error.Message, outcome);
                }
                break;
        }
    }

    /// <summary>Checks the exact JSON example and missing, malformed, out-of-range and unsuccessful replies.</summary>
    [TestMethod]
    [DataRow(200, null, false, "content-type")]
    [DataRow(200, null, true, "body")]
    [DataRow(200, "{}", true, "body")]
    [DataRow(200, """{"foo":12}""", true, null)]
    [DataRow(200, """{"foo":12,"bar":15}""", true, null)]
    [DataRow(200, """{"foo":300}""", true, "body")]
    [DataRow(200, """{"foo":12}""", false, "content-type")]
    [DataRow(500, null, false, "server error")]
    public void OriginalJsonResponse(int status, string? body, bool json, string? error)
    {
        ChatResponse response = Response(status, body, json, null);
        if (error is null)
            Assert.AreEqual(12, response.ReadJson<Example>().Foo);
        else if (error == "server error")
            Assert.AreEqual(ChatFailureKind.ServerSideError, (Assert.ThrowsExactly<ChatResponseException>(() =>
                response.ReadJson<Example>())).Kind);
        else
            StringAssert.Contains(Assert.ThrowsExactly<InvalidDataException>(() => response.ReadJson<Example>()).Message, error);
    }

    private static ChatResponse Response(int status, string? body, bool json, string? retry)
    {
        var headers = new List<string>();
        if (json)
            headers.Add("content-type: application/json");
        if (retry is not null)
            headers.Add("retry-after: " + retry);
        return new ChatResponse(status, null, headers, body is null ? (ReadOnlyMemory<byte>?)null : Encoding.UTF8.GetBytes(body));
    }

    private sealed record Example([property: JsonPropertyName("foo"), JsonRequired] byte Foo);
}
