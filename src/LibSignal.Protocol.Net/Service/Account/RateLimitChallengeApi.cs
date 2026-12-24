// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/RateLimitChallengeApi.kt (Signal-Android v8.40.2).

#nullable enable

using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Service.WebSocket;

namespace LibSignal.Service.Account;

/// <summary>Requests and responds to rate-limit challenges for an authenticated account.</summary>
public sealed class RateLimitChallengeApi(SignalWebSocket authenticated)
{
    /// <summary>Asks the server to send a challenge to the device's push token.</summary>
    public Task RequestPushChallengeAsync(CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Post, "/v1/challenge/push", cancellationToken: cancellationToken);

    /// <summary>Submits the challenge delivered to the device's push token.</summary>
    public Task SubmitPushChallengeAsync(string challenge, CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Put, "/v1/challenge", new { challenge, type = "rateLimitPushChallenge" },
            cancellationToken);

    /// <summary>Submits a captcha solution for the specified rate-limit challenge.</summary>
    public Task SubmitCaptchaChallengeAsync(string challenge, string token, CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Put, "/v1/challenge", new { type = "captcha", token = challenge, captcha = token },
            cancellationToken);
}
