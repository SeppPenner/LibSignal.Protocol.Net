// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/registration.rs, rust/net/chat/src/registration/service.rs and
// rust/net/chat/src/ws/registration/{request,error}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;

namespace LibSignal.Net;

/// <summary>A registration request failed. The response may carry the most recent session state.</summary>
public sealed class RegistrationException : IOException
{
    internal RegistrationException(ChatResponse response, RegistrationSession? session, RegistrationError? error = null,
        VerificationCodeDeliveryFailure? delivery = null, RegistrationLockInfo? registrationLock = null)
        : base($"The registration service returned HTTP {response.StatusCode}.")
    {
        Response = response;
        Session = session;
        Error = error;
        DeliveryFailure = delivery;
        RegistrationLock = registrationLock;
        Challenge = response.StatusCode == 428 ? ChatConnection.ReadRateLimitChallenge(response)?.Challenge : null;
        Kind = Error is not null ? ChatFailureKind.ServiceSpecific : Challenge is not null ? ChatFailureKind.Challenge :
            ChatResponseException.Classify(response);
    }

    /// <summary>The HTTP error response from the registration service.</summary>
    public ChatResponse Response { get; }
    /// <summary>The session state recovered from the response, if provided.</summary>
    public RegistrationSession? Session { get; }
    /// <summary>The retry delay in seconds, if provided.</summary>
    public ulong? RetryAfterSeconds => ChatConnection.ReadNumericHeader(Response.Headers, "retry-after");
    /// <summary>The failure classification used by the Signal chat API.</summary>
    public ChatFailureKind Kind { get; }
    /// <summary>The endpoint-specific error, when the response maps to one.</summary>
    public RegistrationError? Error { get; }
    /// <summary>The delivery failure information returned for a verification code.</summary>
    public VerificationCodeDeliveryFailure? DeliveryFailure { get; }
    /// <summary>The registration lock information returned by the service.</summary>
    public RegistrationLockInfo? RegistrationLock { get; }
    /// <summary>The requested rate limit challenge, when the server provided a valid challenge.</summary>
    public Grpc.Messages.ChallengeRequired? Challenge { get; }
}

/// <summary>A registration workflow using a reusable unauthenticated chat connection.</summary>
public sealed class RegistrationService : IAsyncDisposable
{
    private const string SessionPath = "/v1/verification/session";
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };
    private readonly Func<CancellationToken, Task<ChatConnection>> connect;
    private readonly SemaphoreSlim operations = new(1, 1);
    private readonly CancellationTokenSource stop = new();
    private readonly CancellationToken stopped;
    private readonly TimeProvider clock;
    private readonly ITimer idleTimer;
    private ChatConnection? connection;
    private RegistrationSession? session;
    private long idleSince;
    private int disposed;

    /// <summary>Creates a registration service that obtains unauthenticated chat connections from the selected environment.</summary>
    public RegistrationService(SignalNetwork network, string userAgent = "LibSignal.Protocol.Net")
        : this(token => network.ConnectChatAsync(new ChatConnectionOptions { UserAgent = userAgent }, token),
            (network ?? throw new ArgumentNullException(nameof(network))).TimeProvider)
    { }

    /// <summary>Creates a registration service using the specified unauthenticated connection factory.</summary>
    public RegistrationService(Func<CancellationToken, Task<ChatConnection>> connect)
        : this(connect, TimeProvider.System)
    { }

    internal RegistrationService(Func<CancellationToken, Task<ChatConnection>> connect, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(connect);
        this.connect = connect;
        this.clock = clock;
        stopped = stop.Token;
        idleTimer = clock.CreateTimer(state => _ = ExpireIdleConnectionAsync(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>The most recent validated session state for this registration workflow.</summary>
    public RegistrationSession? Session => Volatile.Read(ref session);

    /// <summary>Creates a verification session for the phone number.</summary>
    public Task<RegistrationSession> CreateSessionAsync(E164 number, RegistrationPushToken? push = null,
        string? mobileCountryCode = null, string? mobileNetworkCode = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(number);
        var body = new Dictionary<string, object> { ["number"] = number.ToString() };
        if (push is not null)
            AddPushToken(body, push);
        if (mobileCountryCode is not null)
            body["mcc"] = mobileCountryCode;
        if (mobileNetworkCode is not null)
            body["mnc"] = mobileNetworkCode;
        return WithConnectionAsync((chat, token) => UpdateSessionAsync(chat, HttpMethod.Post, SessionPath, body,
            null, false, null, token), cancellationToken);
    }

    /// <summary>Resumes the workflow associated with a saved session ID.</summary>
    public Task<RegistrationSession> ResumeSessionAsync(RegistrationSessionId id, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        return WithConnectionAsync((chat, token) => UpdateSessionAsync(chat, HttpMethod.Get, $"{SessionPath}/{id.Value}",
            null, null, false, id, token), cancellationToken);
    }

    /// <summary>Submits a solved captcha for the active registration session.</summary>
    public Task<RegistrationSession> SubmitCaptchaAsync(string captcha, CancellationToken cancellationToken = default) =>
        ForActiveSessionAsync(HttpMethod.Patch, "", new { captcha }, null, false, cancellationToken);

    /// <summary>Requests a push challenge sent to the supplied device token.</summary>
    public Task<RegistrationSession> RequestPushChallengeAsync(RegistrationPushToken push, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(push);
        var body = new Dictionary<string, object>();
        AddPushToken(body, push);
        return ForActiveSessionAsync(HttpMethod.Patch, "", body, null, false, cancellationToken);
    }

    /// <summary>Submits the answer received from a device push challenge.</summary>
    public Task<RegistrationSession> SubmitPushChallengeAsync(string pushChallenge, CancellationToken cancellationToken = default) =>
        ForActiveSessionAsync(HttpMethod.Patch, "", new { pushChallenge }, null, false, cancellationToken);

    /// <summary>Requests a verification code through SMS or a voice call.</summary>
    public Task<RegistrationSession> RequestVerificationCodeAsync(VerificationTransport transport, string client,
        string? acceptLanguage = null, CancellationToken cancellationToken = default) =>
        ForActiveSessionAsync(HttpMethod.Post, "/code", new
        {
            transport = transport switch
            {
                VerificationTransport.Sms => "sms",
                VerificationTransport.Voice => "voice",
                _ => throw new ArgumentOutOfRangeException(nameof(transport)),
            },
            client,
        }, acceptLanguage, true, cancellationToken);

    /// <summary>Submits a verification code and updates the active session.</summary>
    public Task<RegistrationSession> SubmitVerificationCodeAsync(string code, CancellationToken cancellationToken = default) =>
        ForActiveSessionAsync(HttpMethod.Put, "/code", new { code }, null, true, cancellationToken);

    /// <summary>Checks candidate SVR2 credentials for the phone number being registered.</summary>
    public Task<IReadOnlyDictionary<string, Svr2CredentialMatch>> CheckSvr2CredentialsAsync(E164 number,
        IReadOnlyList<string> tokens, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(number);
        ArgumentNullException.ThrowIfNull(tokens);
        return WithConnectionAsync<IReadOnlyDictionary<string, Svr2CredentialMatch>>(async (chat, token) =>
        {
            ChatResponse response = await SendJsonAsync(chat, HttpMethod.Post, "/v2/svr/auth/check",
                new { number = number.ToString(), tokens }, null, token).ConfigureAwait(false);
            if (response.StatusCode is < 200 or >= 300)
                throw RegistrationErrors.ForSvr2Credentials(response);
            using JsonDocument document = ChatConnection.ParseJson(response);
            var results = new Dictionary<string, Svr2CredentialMatch>();
            foreach (JsonProperty property in document.RootElement.GetProperty("matches").EnumerateObject())
                results.Add(property.Name, property.Value.GetString() switch
                {
                    "match" => Svr2CredentialMatch.Match,
                    "no-match" => Svr2CredentialMatch.NoMatch,
                    "invalid" => Svr2CredentialMatch.Invalid,
                    _ => throw new InvalidDataException("Unknown SVR2 credential check result."),
                });
            return new ReadOnlyDictionary<string, Svr2CredentialMatch>(results);
        }, cancellationToken);
    }

    /// <summary>Registers or recovers an account and installs its identity keys and prekeys.</summary>
    public Task<RegistrationAccount> RegisterAccountAsync(AccountRegistrationMethod method, RegistrationAccountAttributes attributes,
        RegistrationKeys aciKeys, string accountPassword, RegistrationPhoneIdentity? phoneIdentity = null,
        RegistrationPushToken? notifications = null, bool skipDeviceTransfer = false, uint? oneTimePassword = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(attributes);
        ArgumentNullException.ThrowIfNull(aciKeys);
        ArgumentNullException.ThrowIfNull(accountPassword);
        if (method.RequiresRecoveryPassword && attributes.RecoveryPassword.IsEmpty)
            throw new ArgumentException("Registration without a phone number requires a recovery password.", nameof(attributes));
        if (phoneIdentity is null && method.NeedsTemporaryPni)
        {
            using var random = RandomNumberGenerator.Create();
            phoneIdentity = RegistrationPhoneIdentity.GenerateTemporary(random);
        }
        var accountAttributes = new Dictionary<string, object>
        {
            ["fetchesMessages"] = notifications is null,
            ["recoveryPassword"] = attributes.RecoveryPassword.ToArray(),
            ["registrationId"] = attributes.RegistrationId,
            ["unidentifiedAccessKey"] = Array.ConvertAll(attributes.UnidentifiedAccessKey.ToArray(), value => (int)value),
            ["unrestrictedUnidentifiedAccess"] = attributes.UnrestrictedUnidentifiedAccess,
            ["discoverableByPhoneNumber"] = attributes.DiscoverableByPhoneNumber,
            ["capabilities"] = attributes.Capabilities.Distinct().ToDictionary(value => value, _ => true),
        };
        if (attributes.Name is { } name)
            accountAttributes["name"] = name.ToArray();
        if (attributes.RegistrationLock is not null)
            accountAttributes["registrationLock"] = attributes.RegistrationLock;
        var body = new Dictionary<string, object>
        {
            [method.Field] = method.Value ?? attributes.RecoveryPassword.ToArray(),
            ["accountAttributes"] = accountAttributes,
            ["skipDeviceTransfer"] = skipDeviceTransfer,
            ["aciIdentityKey"] = aciKeys.IdentityKey.Serialize(),
            ["aciSignedPreKey"] = aciKeys.SignedPreKey,
            ["aciPqLastResortPreKey"] = aciKeys.LastResortPreKey,
        };
        if (phoneIdentity is not null)
        {
            accountAttributes["pniRegistrationId"] = phoneIdentity.RegistrationId;
            body["pniIdentityKey"] = phoneIdentity.Keys.IdentityKey.Serialize();
            body["pniSignedPreKey"] = phoneIdentity.Keys.SignedPreKey;
            body["pniPqLastResortPreKey"] = phoneIdentity.Keys.LastResortPreKey;
        }
        if (oneTimePassword is not null)
            body["totp"] = oneTimePassword.Value;
        if (notifications is not null)
            body["pushToken"] = new Dictionary<string, string>
            {
                [notifications.Type switch
                {
                    RegistrationPushTokenType.Apn => "apnRegistrationId",
                    RegistrationPushTokenType.Fcm => "gcmRegistrationId",
                    _ => throw new ArgumentOutOfRangeException(nameof(notifications)),
                }] = notifications.Value,
            };
        var headers = new Dictionary<string, string>
        {
            ["authorization"] = SignalCredentials.BasicAuthorization(method.Username, accountPassword),
        };
        return WithConnectionAsync(async (chat, token) =>
        {
            ChatResponse response = await SendJsonAsync(chat, HttpMethod.Post, "/v1/registration", body, headers, token)
                .ConfigureAwait(false);
            if (response.StatusCode is < 200 or >= 300)
                throw RegistrationErrors.ForAccount(response, method.Field);
            return response.ReadJson<RegistrationAccount>(Json, allowRateLimitChallenges: false);
        }, cancellationToken);
    }

    private static void AddPushToken(Dictionary<string, object> body, RegistrationPushToken push)
    {
        body["pushTokenType"] = push.Type switch
        {
            RegistrationPushTokenType.Apn => "apn",
            RegistrationPushTokenType.Fcm => "fcm",
            _ => throw new ArgumentOutOfRangeException(nameof(push)),
        };
        body["pushToken"] = push.Value;
    }

    private Task<RegistrationSession> ForActiveSessionAsync(HttpMethod method, string path, object? body,
        string? acceptLanguage, bool recover, CancellationToken cancellationToken) =>
        WithConnectionAsync((chat, token) =>
        {
            var id = Session?.Id ?? throw new InvalidOperationException("Create or resume a registration session first.");
            return UpdateSessionAsync(chat, method, $"{SessionPath}/{id.Value}{path}", body, acceptLanguage, recover, id, token);
        }, cancellationToken);

    private async Task<RegistrationSession> UpdateSessionAsync(ChatConnection chat, HttpMethod method, string path, object? body,
        string? acceptLanguage, bool recover, RegistrationSessionId? boundId, CancellationToken cancellationToken)
    {
        Dictionary<string, string>? headers = acceptLanguage is null ? null : new() { ["accept-language"] = acceptLanguage };
        ChatResponse response = await SendJsonAsync(chat, method, path, body, headers, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is >= 200 and < 300)
        {
            using JsonDocument document = ChatConnection.ParseJson(response);
            RegistrationSession updated = ReadSession(document.RootElement, boundId, requireId: true);
            Volatile.Write(ref session, updated);
            return updated;
        }

        RegistrationSession? recovered = null;
        if (recover && (response.StatusCode is 409 or 429 || response.StatusCode == 418 && method == HttpMethod.Post) &&
            response.Body is { Length: > 0 })
        {
            try
            {
                using JsonDocument document = ChatConnection.ParseJsonBody(response);
                recovered = ReadSession(document.RootElement, boundId, requireId: false);
                Volatile.Write(ref session, recovered);
            }
            catch (Exception error) when (error is JsonException or InvalidDataException or FormatException)
            {
                // A failed request may omit its recoverable session state.
            }
        }
        throw RegistrationErrors.ForSession(response, recovered, method, verificationCode: recover);
    }

    private static RegistrationSession ReadSession(JsonElement json, RegistrationSessionId? current, bool requireId)
    {
        RegistrationSessionId? responseId = null;
        if (requireId)
        {
            if (!json.TryGetProperty("id", out var value) || value.ValueKind != JsonValueKind.String)
                throw new InvalidDataException("Missing registration session ID.");
            responseId = new RegistrationSessionId(value.GetString()!);
        }
        var id = current ?? responseId ?? throw new InvalidDataException("Missing registration session ID.");
        var state = json.Deserialize<SessionStateJson>(Json) ?? throw new InvalidDataException("Missing registration session state.");
        return new RegistrationSession(id, state.AllowedToRequestCode, state.Verified, state.NextSms, state.NextCall,
            state.NextVerificationAttempt, Array.AsReadOnly(state.RequestedInformation ?? []));
    }

    private sealed record SessionStateJson(bool AllowedToRequestCode, bool Verified, uint? NextSms, uint? NextCall,
        uint? NextVerificationAttempt, string[]? RequestedInformation);

    private static Task<ChatResponse> SendJsonAsync(ChatConnection chat, HttpMethod method, string path, object? body,
        Dictionary<string, string>? headers, CancellationToken token)
    {
        if (body is null)
            return chat.SendAsync(method, path, null, headers, RequestTimeout, token);
        headers ??= new Dictionary<string, string>();
        headers["content-type"] = "application/json";
        return chat.SendAsync(method, path, JsonSerializer.SerializeToUtf8Bytes(body, Json), headers, RequestTimeout, token);
    }

    private async Task<T> WithConnectionAsync<T>(Func<ChatConnection, CancellationToken, Task<T>> action, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stopped);
        await operations.WaitAsync(lifetime.Token).ConfigureAwait(false);
        try
        {
            while (true)
            {
                if (connection is not null && (!connection.IsConnected || IsIdle()))
                {
                    await connection.DisposeAsync().ConfigureAwait(false);
                    connection = null;
                }
                connection ??= await OpenAsync(lifetime.Token).ConfigureAwait(false);
                try
                {
                    return await action(connection, lifetime.Token).ConfigureAwait(false);
                }
                catch (ChatDisconnectedException error) when (error.Kind == ChatFailureKind.Closed)
                {
                    await connection.DisposeAsync().ConfigureAwait(false);
                    connection = null;
                }
            }
        }
        finally
        {
            idleSince = clock.GetTimestamp();
            if (Volatile.Read(ref disposed) == 0)
                idleTimer.Change(IdleTimeout, Timeout.InfiniteTimeSpan);
            operations.Release();
        }
    }

    private bool IsIdle() => clock.GetElapsedTime(idleSince) >= IdleTimeout;

    private async Task ExpireIdleConnectionAsync()
    {
        if (!operations.Wait(0))
            return;
        try
        {
            if (Volatile.Read(ref disposed) == 0 && connection is not null && IsIdle())
            {
                var previous = connection;
                connection = null;
                await previous.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            operations.Release();
        }
    }

    private async Task<ChatConnection> OpenAsync(CancellationToken token)
    {
        int failures = 0;
        long? previousFailure = null;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                return await connect(token).ConfigureAwait(false);
            }
            catch (Exception error) when (error is TimeoutException or WebSocketException or IOException &&
                error is not SignalUpgradeException { IsFatal: true } && !token.IsCancellationRequested)
            {
                long now = clock.GetTimestamp();
                float age = previousFailure is { } previous
                    ? (float)Math.Clamp(clock.GetElapsedTime(previous, now).TotalMinutes, 0, 1)
                    : 1;
                float countFactor = (MathF.Pow(10, failures / 5f) - 1) / 9;
                float ageFactor = (1.5f - MathF.Pow(1.5f, age)) / 0.5f;
                previousFailure = now;
                failures = Math.Min(5, failures + 1);
                await Task.Delay(TimeSpan.FromSeconds(30 * ageFactor * countFactor), clock, token).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Stops registration requests and releases the chat connection.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        await stop.CancelAsync().ConfigureAwait(false);
        await operations.WaitAsync().ConfigureAwait(false);
        try
        {
            await idleTimer.DisposeAsync().ConfigureAwait(false);
            if (connection is not null)
                await connection.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            operations.Release();
            stop.Dispose();
        }
    }
}
