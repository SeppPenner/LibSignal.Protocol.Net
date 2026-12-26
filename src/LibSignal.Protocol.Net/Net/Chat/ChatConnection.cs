// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat.rs, rust/net/src/chat/ws.rs, rust/net/src/connect_state.rs and
// rust/bridge/shared/types/src/net/remote_config.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.WebSockets;
using System.Text.Json;
using System.Net.Http;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net.Proto.Chat;

namespace LibSignal.Net;

/// <summary>Options sent in the WebSocket upgrade request.</summary>
public sealed class ChatConnectionOptions
{
    /// <summary>The optional Basic authentication credentials for the device.</summary>
    public SignalCredentials? Credentials { get; init; }

    /// <summary>Whether to deliver stories to this authenticated device.</summary>
    public bool ReceiveStories { get; init; }

    /// <summary>The optional Accept-Language header value.</summary>
    public string? AcceptLanguage { get; init; }

    /// <summary>The application's HTTP User-Agent header value.</summary>
    public string UserAgent { get; init; } = "LibSignal.Protocol.Net";

    /// <summary>Whether to use available gRPC APIs when the chat upgrade negotiates HTTP/2.</summary>
    public bool UseGrpc { get; init; } = true;

    /// <summary>The enabled Signal remote configuration entries to apply when opening this connection.</summary>
    /// <remarks>A gRPC override with value <c>ws</c> selects WebSocket for the corresponding API.</remarks>
    public IReadOnlyDictionary<string, string> RemoteConfiguration { get; init; } = ReadOnlyDictionary<string, string>.Empty;

    internal IReadOnlyDictionary<string, string> Headers()
    {
        var headers = new Dictionary<string, string> { ["user-agent"] = $"{UserAgent} libsignal/0.110.0" };
        if (Credentials is not null)
        {
            headers.Add("authorization", Credentials.Authorization);
            headers.Add("x-signal-receive-stories", ReceiveStories ? "true" : "false");
        }
        if (!string.IsNullOrEmpty(AcceptLanguage))
            headers.Add("accept-language", AcceptLanguage);
        return headers;
    }
}

/// <summary>A fully received chat response.</summary>
/// <param name="StatusCode">The HTTP status code in the response envelope.</param>
/// <param name="Message">The optional HTTP reason phrase.</param>
/// <param name="Headers">The headers encoded as name and value lines.</param>
/// <param name="Body">The response payload, if present.</param>
public sealed record ChatResponse(int StatusCode, string? Message, IReadOnlyList<string> Headers, ReadOnlyMemory<byte>? Body)
{
    /// <summary>Returns the trimmed values for a case-insensitive header name in wire order.</summary>
    public IEnumerable<string> GetHeaderValues(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        foreach (string header in Headers)
        {
            int colon = header.IndexOf(':');
            if (colon > 0 && header.AsSpan(0, colon).Equals(name, StringComparison.OrdinalIgnoreCase))
                yield return header[(colon + 1)..].Trim();
        }
    }

    /// <summary>Throws an exception carrying the response if its status is outside the 2xx range.</summary>
    public void EnsureSuccess()
    {
        if (StatusCode is < 200 or >= 300)
            throw new ChatResponseException(this);
    }

    /// <summary>Checks the status and requires a response without a content-type header or body.</summary>
    public void EnsureEmpty(bool allowRateLimitChallenges = true)
    {
        EnsureResponseStatus(allowRateLimitChallenges);
        if (Headers.Any(header => header.StartsWith("content-type:", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Unexpected content-type for an empty response.");
        if (Body is not null)
            throw new InvalidDataException("Unexpected body for an empty response.");
    }

    /// <summary>Checks the status and decodes the JSON response body to the specified type.</summary>
    public T ReadJson<T>(JsonSerializerOptions? options = null, bool allowRateLimitChallenges = true)
    {
        EnsureResponseStatus(allowRateLimitChallenges);
        using JsonDocument document = ChatConnection.ParseJsonBody(this);
        try
        {
            return document.Deserialize<T>(options) ?? throw new InvalidDataException("Missing JSON response body value.");
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Invalid JSON response body.", error);
        }
    }

    private void EnsureResponseStatus(bool allowRateLimitChallenges)
    {
        if (allowRateLimitChallenges && StatusCode == 428 && ChatConnection.ReadRateLimitChallenge(this) is { } challenge)
            throw challenge;
        EnsureSuccess();
    }
}

/// <summary>A service error returned by a chat API request.</summary>
public sealed class ChatResponseException : IOException
{
    internal ChatResponseException(ChatResponse response, ChatFailureKind? kind = null, string? message = null)
        : base(message ?? (response.StatusCode == 422
            ? "The chat request did not pass server validation (HTTP 422)."
            : $"The chat request returned HTTP {response.StatusCode}."))
    {
        Response = response;
        Kind = kind ?? Classify(response);
    }

    internal static ChatFailureKind Classify(ChatResponse response) => response.StatusCode switch
        {
            >= 500 and < 600 => ChatFailureKind.ServerSideError,
            429 when ChatConnection.ReadNumericHeader(response.Headers, "retry-after") is <= uint.MaxValue => ChatFailureKind.RetryLater,
            _ => ChatFailureKind.Unexpected,
        };

    /// <summary>The status code, headers and body returned by the service.</summary>
    public ChatResponse Response { get; }

    /// <summary>The failure classification used by the Signal chat API.</summary>
    public ChatFailureKind Kind { get; }

    /// <summary>The server's retry delay in seconds, when supplied.</summary>
    public ulong? RetryAfterSeconds => ChatConnection.ReadNumericHeader(Response.Headers, "retry-after");
}

/// <summary>A chat connection that closed while handling requests.</summary>
public sealed class ChatDisconnectedException : IOException
{
    internal ChatDisconnectedException(ushort? closeCode, Exception? cause = null) : base(closeCode is null
        ? "The chat connection closed."
        : $"The peer closed the chat connection with code {closeCode}.", cause) => CloseCode = closeCode;

    /// <summary>The peer's WebSocket close code, if supplied.</summary>
    public ushort? CloseCode { get; }

    /// <summary>The disconnection kind reported by the chat service.</summary>
    public ChatFailureKind Kind => CloseCode switch
    {
        4401 => ChatFailureKind.ConnectionInvalidated,
        4409 => ChatFailureKind.ConnectedElsewhere,
        _ => ChatFailureKind.Closed,
    };
}

internal interface IChatTransport : IEnclaveTransport
{
    IReadOnlyDictionary<string, IEnumerable<string>> Headers { get; }
    (IPAddress Target, IPAddress Local)? NetworkAddresses { get; }
    Task? Http2Shutdown { get; }
    bool IsDirect { get; }
    SignalConnectionInfo? ConnectionInfo => null;
    Task CloseOutputAsync(CancellationToken cancellationToken);
}

/// <summary>An authenticated or unauthenticated Signal chat WebSocket connection.</summary>
public sealed partial class ChatConnection : IAsyncDisposable
{
    private readonly IChatTransport socket;
    private readonly SignalGrpcClient? grpc;
    private readonly IReadOnlyDictionary<string, string> remoteConfiguration;
    private readonly Func<CancellationToken, Task<ChatConnection>> connect;
    private readonly SignalNetworkOptions network;
    private readonly TimeSpan requestTimeout;
    private readonly TimeSpan interfaceCheckInterval;
    private readonly CancellationTokenSource stop = new();
    private readonly CancellationToken stoppedToken;
    private readonly SemaphoreSlim write = new(1, 1);
    private readonly ConcurrentDictionary<ulong, TaskCompletionSource<ChatResponse>> pending = new();
    private readonly Channel<ChatEvent> events = Channel.CreateBounded<ChatEvent>(new BoundedChannelOptions(1024)
    {
        SingleWriter = true,
        SingleReader = true,
    });
    private readonly Task<Exception?> completion;
    private Task<ChatResponse>? monitoredRequest;
    private Exception? disconnectCause;
    private long nextId = -1;
    private int stopped;

    internal ChatConnection(IChatTransport socket, Func<CancellationToken, Task<ChatConnection>> connect,
        SignalNetworkOptions network, SignalGrpcClient? grpc, IReadOnlyDictionary<string, string> remoteConfiguration,
        bool authenticated = false)
    {
        this.socket = socket;
        this.connect = connect;
        this.network = network;
        network.StartNetworkChangeTracking();
        requestTimeout = network.RequestTimeout;
        this.grpc = grpc;
        IsAuthenticated = authenticated;
        this.remoteConfiguration = new Dictionary<string, string>(remoteConfiguration, StringComparer.Ordinal);
        stoppedToken = stop.Token;
        const uint maximumDelay = uint.MaxValue - 1;
        interfaceCheckInterval = this.remoteConfiguration.TryGetValue("chatRequestConnectionCheckTimeoutMillis", out string? check) &&
            ulong.TryParse(check, NumberStyles.None, CultureInfo.InvariantCulture, out ulong milliseconds)
            ? milliseconds <= maximumDelay ? TimeSpan.FromMilliseconds(Math.Max(1, milliseconds)) : Timeout.InfiniteTimeSpan
            : TimeSpan.FromSeconds(5);
        if (socket.Headers.TryGetValue(SignalServiceEndpoint.ChatConfirmationHeader, out var timestamps) &&
            ulong.TryParse(timestamps.FirstOrDefault(), NumberStyles.None, CultureInfo.InvariantCulture, out ulong timestamp))
            events.Writer.TryWrite(new ChatServerTimestamp(timestamp));

        string[] alerts = socket.Headers.TryGetValue("x-signal-alert", out var values)
            ? values.SelectMany(SplitAlerts).ToArray()
            : [];
        events.Writer.TryWrite(new ChatAlerts(Array.AsReadOnly(alerts)));
        completion = ReadLoopAsync();
    }

    /// <summary>Opens a chat WebSocket for the selected environment.</summary>
    public static Task<ChatConnection> ConnectAsync(SignalEnvironment environment, ChatConnectionOptions? chat = null,
        SignalNetworkOptions? network = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(environment);
        SignalServiceEndpoint service = environment.Chat;
        var uri = new UriBuilder(service.Address) { Scheme = "wss", Path = "/v1/websocket/" }.Uri;
        return ConnectCoreAsync(uri, chat ?? new(), network ?? new(), service.StaticAddresses, true, cancellationToken,
            service.RequiresWebSocketConfirmation);
    }

    /// <summary>Opens a chat WebSocket at a custom secure URI with the supplied trust policy.</summary>
    public static Task<ChatConnection> ConnectAsync(Uri uri, ChatConnectionOptions chat,
        SignalNetworkOptions network, CancellationToken cancellationToken = default) =>
        ConnectCoreAsync(uri, chat, network, [], false, cancellationToken);

    internal static async Task<ChatConnection> ConnectCoreAsync(Uri uri, ChatConnectionOptions chat,
        SignalNetworkOptions network, IReadOnlyList<IPAddress> fallback, bool useHttp2, CancellationToken token,
        bool? requireConfirmation = null)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentNullException.ThrowIfNull(chat);
        ArgumentNullException.ThrowIfNull(network);
        network.StartNetworkChangeTracking();
        var routes = new SignalSockets(network, fallback);
        var headers = chat.Headers();
        var socket = await SignalWebSocket.ConnectAsync(uri, routes, network, headers, token, useHttp2,
            usePreconnect: chat.Credentials is not null, requireConfirmation: requireConfirmation).ConfigureAwait(false);
        SignalGrpcClient? grpc = chat.UseGrpc && socket.SharedHttp2Transport is { } transport
            ? new SignalGrpcClient(new UriBuilder(uri) { Scheme = "https" }.Uri, transport, headers, network, ownsTransport: false)
            : null;
        return new ChatConnection(socket,
            cancellation => ConnectCoreAsync(uri, chat, network, fallback, useHttp2, cancellation, requireConfirmation),
            network, grpc, chat.RemoteConfiguration, authenticated: chat.Credentials is not null);
    }

    internal bool IsAuthenticated { get; }

    private void RequireAuthentication(bool authenticated)
    {
        if (IsAuthenticated != authenticated)
            throw new InvalidOperationException(authenticated
                ? "This operation requires an authenticated chat connection."
                : "This operation requires an anonymous chat connection.");
    }

    internal SignalGrpcClient? GrpcFor(string key) => UseWebSocket(remoteConfiguration, key) ? null : grpc;

    internal static bool UseWebSocket(IReadOnlyDictionary<string, string> config, string key) =>
        config.TryGetValue(key, out string? choice) && choice == "ws";

    internal bool OfferKeyTransparencyCompression => remoteConfiguration.ContainsKey("offerCompressionForKeyTransparency");

    /// <summary>Whether the chat connection is still accepting requests.</summary>
    public bool IsConnected => Volatile.Read(ref stopped) == 0;

    /// <summary>Whether this connection uses a direct route to the chat service.</summary>
    public bool IsConnectedDirectly => IsConnected && socket.IsDirect;

    /// <summary>The established route and resolver for this chat connection.</summary>
    public SignalConnectionInfo? ConnectionInfo => socket.ConnectionInfo;

    /// <summary>Completes on disconnect with the failure cause, or null when closed locally.</summary>
    public Task<Exception?> Completion => completion;

    /// <summary>Reads notifications in server order. Keep one reader active to let the socket make progress.</summary>
    public IAsyncEnumerable<ChatEvent> ReadEventsAsync(CancellationToken cancellationToken = default) =>
        events.Reader.ReadAllAsync(cancellationToken);

    /// <summary>Closes this connection and opens a fresh one using the same options.</summary>
    public async Task<ChatConnection> ReconnectAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await DisposeAsync().ConfigureAwait(false);
        return await connect(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Probes an idle connection after the caller detects a network change.</summary>
    public async Task NotifyNetworkChangedAsync(CancellationToken cancellationToken = default)
    {
        if (network.NotifyNetworkChanged() && pending.IsEmpty)
        {
            ChatResponse response = await SendAsync(HttpMethod.Get, "/v1/keepalive", cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            response.EnsureSuccess();
        }
    }

    /// <summary>Sends a chat request and waits for the response with the matching request ID.</summary>
    public Task<ChatResponse> SendAsync(HttpMethod method, string path, ReadOnlyMemory<byte>? body = null,
        IReadOnlyDictionary<string, string>? headers = null, CancellationToken cancellationToken = default) =>
        SendAsync(method, path, body, headers, null, cancellationToken);

    internal async Task<ChatResponse> SendAsync(HttpMethod method, string path, ReadOnlyMemory<byte>? body,
        IReadOnlyDictionary<string, string>? headers, TimeSpan? responseTimeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(path);
        if (!path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal) ||
            path.Any(c => c <= ' ' || c >= 127 || c == '#'))
            throw new ArgumentException("Expected a valid request path and optional query.", nameof(path));

        cancellationToken.ThrowIfCancellationRequested();
        if (!IsConnected)
            throw await completion.ConfigureAwait(false) ?? new IOException("The chat connection is closed.");

        ulong id = unchecked((ulong)Interlocked.Increment(ref nextId));
        var request = new WebSocketRequestMessage { Id = id, Verb = method.Method, Path = path };
        if (body is { } content)
            request.Body = ByteString.CopyFrom(content.Span);
        if (headers is not null)
            foreach ((string name, string value) in headers)
            {
                if (name.Length == 0 || name.Any(ch => !IsHeaderNameCharacter(ch)) ||
                    !IsHeaderValue(value.AsSpan()))
                    throw new ArgumentException("Invalid chat request header.", nameof(headers));
                request.Headers.Add($"{name}: {value}");
            }

        using var timeout = new CancellationTokenSource(responseTimeout ?? requestTimeout, network.TimeProvider);
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, cancellationToken, stoppedToken);
        var response = new TaskCompletionSource<ChatResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!pending.TryAdd(id, response))
            throw new InvalidOperationException("The generated chat request ID is in use.");
        try
        {
            await WriteAsync(new WebSocketMessage
            {
                Type = WebSocketMessage.Types.Type.Request,
                Request = request,
            }, wait.Token, response.Task).ConfigureAwait(false);
            return await WaitForResponseAsync(response.Task, wait.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            if (stoppedToken.IsCancellationRequested && !timeout.IsCancellationRequested)
            {
                Exception? failure = await completion.ConfigureAwait(false);
                // The receive loop may have delivered the response immediately before disconnecting.
                if (response.Task.IsCompleted)
                    return await response.Task.ConfigureAwait(false);
                throw failure ?? new IOException("The chat connection is closed.");
            }
            throw new TimeoutException("The chat request timed out.");
        }
        finally
        {
            _ = Interlocked.CompareExchange(ref monitoredRequest, null, response.Task);
            pending.TryRemove(id, out _);
        }
    }

    private async Task<ChatResponse> WaitForResponseAsync(Task<ChatResponse> response, CancellationToken token)
    {
        Task<ChatResponse> read = response.WaitAsync(token);
        if (!ReferenceEquals(response, Volatile.Read(ref monitoredRequest)) || socket.NetworkAddresses is not { } addresses)
            return await read.ConfigureAwait(false);

        while (!read.IsCompleted)
        {
            using var untilResponse = CancellationTokenSource.CreateLinkedTokenSource(token);
            Task check = Task.Delay(interfaceCheckInterval, network.TimeProvider, untilResponse.Token);
            Task finished = await Task.WhenAny(read, check).ConfigureAwait(false);
            await untilResponse.CancelAsync().ConfigureAwait(false);
            if (finished == read || read.IsCompleted || token.IsCancellationRequested)
                break;
            if (!network.PreferredChatInterface(addresses.Target).Equals(addresses.Local))
            {
                var error = new IOException("The chat server did not respond after the preferred network interface changed.");
                await StopAfterFailureAsync(error).ConfigureAwait(false);
                break;
            }
        }
        return await read.ConfigureAwait(false);
    }

    private async Task WriteAsync(WebSocketMessage message, CancellationToken token, Task<ChatResponse>? response = null)
    {
        byte[] packet = message.ToByteArray();
        await write.WaitAsync(token).ConfigureAwait(false);
        try
        {
            token.ThrowIfCancellationRequested();
            try
            {
                await socket.SendAsync(packet, stoppedToken).ConfigureAwait(false);
            }
            catch (Exception error) when (error is IOException or WebSocketException or ObjectDisposedException)
            {
                await StopAfterFailureAsync(error).ConfigureAwait(false);
                throw;
            }
            if (response is not null && socket.NetworkAddresses.HasValue && interfaceCheckInterval != Timeout.InfiniteTimeSpan)
                MonitorIfFirst(response);
        }
        finally
        {
            write.Release();
        }
    }

    private void MonitorIfFirst(Task<ChatResponse> response)
    {
        // Later requests in a set do not take over when the first reply arrives.
        Task<ChatResponse>? current;
        do
        {
            current = Volatile.Read(ref monitoredRequest);
            if (current is { IsCompleted: false } || response.IsCompleted)
                return;
        } while (!ReferenceEquals(Interlocked.CompareExchange(ref monitoredRequest, response, current), current));
    }

    private async Task StopAfterFailureAsync(Exception error)
    {
        if (Interlocked.Exchange(ref stopped, 1) != 0)
            return;
        Interlocked.CompareExchange(ref disconnectCause, error, null);
        await stop.CancelAsync().ConfigureAwait(false);
    }

    private async Task<Exception?> ReadLoopAsync()
    {
        Exception? failure = null;
        Task? shutdown = socket.Http2Shutdown is { } notified ? WatchHttp2ShutdownAsync(notified) : null;
        try
        {
            while (!stoppedToken.IsCancellationRequested)
            {
                EnclaveFrame frame = await socket.ReceiveAsync(stoppedToken).ConfigureAwait(false);
                if (frame.Type == WebSocketMessageType.Close)
                {
                    Interlocked.Exchange(ref stopped, 1);
                    await CloseOutputAsync().ConfigureAwait(false);
                    throw new ChatDisconnectedException(frame.CloseCode);
                }
                if (frame.Type != WebSocketMessageType.Binary)
                    continue;
                WebSocketMessage packet;
                try
                {
                    packet = WebSocketMessage.Parser.ParseFrom(frame.Payload.Span);
                }
                catch (InvalidProtocolBufferException)
                {
                    continue;
                }
                if (packet.Type == WebSocketMessage.Types.Type.Response && packet.Request is null && packet.Response is { } response)
                {
                    if (!response.HasId || !pending.TryGetValue(response.Id, out var waiter))
                        continue;
                    try
                    {
                        waiter.TrySetResult(ParseResponse(response));
                    }
                    catch (InvalidDataException error)
                    {
                        waiter.TrySetException(error);
                    }
                }
                else if (packet.Type == WebSocketMessage.Types.Type.Request && packet.Response is null &&
                    packet.Request is { HasId: true } request)
                {
                    await PublishServerRequestAsync(request).ConfigureAwait(false);
                }
            }
        }
        catch (Exception error) when (error is IOException or InvalidDataException or TimeoutException or WebSocketException or OperationCanceledException or ObjectDisposedException)
        {
            if (!stoppedToken.IsCancellationRequested)
                failure = error;
        }
        finally
        {
            Interlocked.Exchange(ref stopped, 1);
            failure ??= Volatile.Read(ref disconnectCause);
            if (failure is not null and not ChatDisconnectedException)
                failure = new ChatDisconnectedException(null, failure);
            await stop.CancelAsync().ConfigureAwait(false);
            if (shutdown is not null)
                await shutdown.ConfigureAwait(false);
            events.Writer.TryComplete(failure);
            grpc?.Dispose();
            await socket.DisposeAsync().ConfigureAwait(false);
        }
        return failure;
    }

    private async Task WatchHttp2ShutdownAsync(Task notified)
    {
        try
        {
            await notified.WaitAsync(stoppedToken).ConfigureAwait(false);
            await StopAfterFailureAsync(new IOException("The HTTP/2 connection carrying chat is shutting down.")).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppedToken.IsCancellationRequested)
        {
            // The chat connection closed independently of the HTTP/2 peer.
        }
    }

    private ValueTask PublishServerRequestAsync(WebSocketRequestMessage request)
    {
        ChatEvent delivery = (request.Verb, request.Path) switch
        {
            ("PUT", "/api/v1/queue/empty") => new ChatQueueEmpty(),
            ("PUT", "/api/v1/message") => new ChatIncomingMessage(request.Id, request.Body.Memory,
                ReadNumericHeader(request.Headers, "x-signal-timestamp") ?? 0, MakeAcknowledgement(request.Id)),
            _ => new ChatServerRequest(request.Id, request.Verb, request.Path, Array.AsReadOnly(request.Headers.ToArray()),
                request.HasBody ? request.Body.Memory : (ReadOnlyMemory<byte>?)null, MakeAcknowledgement(request.Id)),
        };
        return events.Writer.WriteAsync(delivery, stoppedToken);
    }

    private Func<int, CancellationToken, Task> MakeAcknowledgement(ulong id)
    {
        int sent = 0;
        return (status, cancellation) =>
        {
            if (status is < 100 or > 999)
                throw new ArgumentOutOfRangeException(nameof(status));
            using var httpResponse = new HttpResponseMessage((HttpStatusCode)status);
            string reason = httpResponse.ReasonPhrase ?? throw new ArgumentOutOfRangeException(nameof(status));
            cancellation.ThrowIfCancellationRequested();
            if (!IsConnected)
                return Task.FromException(new IOException("The delivery connection closed."));
            if (Interlocked.Exchange(ref sent, 1) != 0)
                throw new InvalidOperationException("The delivery was already acknowledged.");

            return SendAcknowledgementAsync(status, reason);
        };

        async Task SendAcknowledgementAsync(int status, string reason)
        {
            try
            {
                await WriteAsync(new WebSocketMessage
                {
                    Type = WebSocketMessage.Types.Type.Response,
                    Response = new WebSocketResponseMessage { Id = id, Status = (uint)status, Message = reason },
                }, stoppedToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException error) when (stoppedToken.IsCancellationRequested)
            {
                throw new IOException("The delivery connection closed.", error);
            }
        }
    }

    internal static ulong? ReadNumericHeader(IEnumerable<string> headers, string key)
    {
        ulong? value = null;
        foreach (string header in headers)
        {
            int colon = header.IndexOf(':');
            if (colon > 0 && header.AsSpan(0, colon).Equals(key, StringComparison.OrdinalIgnoreCase) &&
                ulong.TryParse(header.AsSpan(colon + 1).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out ulong number))
                value = number;
        }
        return value;
    }

    internal static ChatResponse ParseResponse(WebSocketResponseMessage response)
    {
        if (response.Status is < 100 or > 999 || response.Headers.Any(header => !IsValidHeader(header)))
            throw new InvalidDataException("Invalid chat response envelope.");
        return new ChatResponse((int)response.Status, response.HasMessage ? response.Message : null,
            Array.AsReadOnly(response.Headers.ToArray()), response.HasBody ? response.Body.Memory : (ReadOnlyMemory<byte>?)null);
    }

    private static IEnumerable<string> SplitAlerts(string value)
    {
        string[] parts = value.Split(',');
        int count = parts[^1].Length == 0 ? parts.Length - 1 : parts.Length;
        return parts.Take(count).Select(part => part.Trim());
    }

    private static bool IsHeaderNameCharacter(char ch) =>
        char.IsAsciiLetterOrDigit(ch) || "!#$%&'*+-.^_`|~".Contains(ch, StringComparison.Ordinal);

    private static bool IsHeaderValue(ReadOnlySpan<char> value)
    {
        foreach (char character in value)
            if (character < ' ' && character != '\t' || character > '~')
                return false;
        return true;
    }

    private static bool IsValidHeader(string header)
    {
        int colon = header.IndexOf(':');
        if (colon <= 0 || !IsHeaderValue(header.AsSpan(colon + 1).Trim()))
            return false;
        foreach (char character in header.AsSpan(0, colon))
            if (!IsHeaderNameCharacter(character))
                return false;
        return true;
    }

    /// <summary>Stops receiving events and releases the socket.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref stopped, 1) == 0)
        {
            try
            {
                await CloseOutputAsync().ConfigureAwait(false);
            }
            finally
            {
                await stop.CancelAsync().ConfigureAwait(false);
            }
        }
        await completion.ConfigureAwait(false);
    }

    private async Task CloseOutputAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        try
        {
            await write.WaitAsync(deadline.Token).ConfigureAwait(false);
            try
            {
                await socket.CloseOutputAsync(deadline.Token).ConfigureAwait(false);
            }
            finally
            {
                write.Release();
            }
        }
        catch (Exception error) when (error is IOException or WebSocketException or OperationCanceledException or ObjectDisposedException)
        {
            // The receive loop still needs to release the connection if the close frame could not be sent.
        }
    }
}
