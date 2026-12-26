// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/websocket/SignalWebSocket.kt,
// WebSocketFactory.java and WebSocketUnavailableException.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Service.Messages;

namespace LibSignal.Service.WebSocket;

/// <summary>Opens a fresh chat connection when the service socket needs one.</summary>
public delegate Task<ChatConnection> WebSocketFactory(CancellationToken cancellationToken);

/// <summary>Manages one authenticated or unauthenticated Signal service WebSocket.</summary>
public sealed class SignalWebSocket : IAsyncDisposable
{
    private readonly SemaphoreSlim lifecycle = new(1, 1);
    private readonly object connectionAttemptLock = new();
    private readonly object stateLock = new();
    private readonly HashSet<ChannelWriter<WebSocketConnectionState>> stateListeners = [];
    private readonly WebSocketFactory factory;
    private readonly Func<bool> canConnect;
    private readonly IHealthMonitor? healthMonitor;
    private readonly TimeProvider timeProvider;
    private readonly TimeSpan idleTimeout;
    private readonly ITimer? idleTimer;
    private readonly HashSet<string> keepAliveTokens = new(StringComparer.Ordinal);
    private CancellationTokenSource? connectionAttempt;
    private TaskCompletionSource<LibSignalChatConnection>? pendingConnection;
    private long connectionGeneration;
    private long lastUse;
    private volatile LibSignalChatConnection? current;
    private volatile WebSocketConnectionState state;
    private bool disposed;
    private bool stateCompleted;

    /// <summary>Creates a service socket using the supplied chat connection factory.</summary>
    public SignalWebSocket(WebSocketFactory factory, bool identified, IHealthMonitor? healthMonitor = null,
        Func<bool>? canConnect = null, TimeProvider? timeProvider = null, TimeSpan? idleTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(factory);
        this.factory = factory;
        this.healthMonitor = healthMonitor;
        this.canConnect = canConnect ?? (() => true);
        this.timeProvider = timeProvider ?? TimeProvider.System;
        IsIdentified = identified;
        this.idleTimeout = idleTimeout ?? Timeout.InfiniteTimeSpan;
        if (this.idleTimeout != Timeout.InfiniteTimeSpan)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(this.idleTimeout, TimeSpan.Zero, nameof(idleTimeout));
            idleTimer = this.timeProvider.CreateTimer(state => _ = ExpireIdleAsync(), null,
                Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
    }

    /// <summary>Creates a service socket over the supplied network and chat options.</summary>
    public static SignalWebSocket Create(SignalNetwork network, ChatConnectionOptions? chat = null,
        IHealthMonitor? healthMonitor = null, Func<bool>? canConnect = null, TimeProvider? timeProvider = null,
        TimeSpan? idleTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(network);
        return new(token => network.ConnectChatAsync(chat, token), chat?.Credentials is not null,
            healthMonitor, canConnect, timeProvider, idleTimeout);
    }

    /// <summary>Whether this socket authenticates its WebSocket upgrade as a device.</summary>
    public bool IsIdentified { get; }

    /// <summary>Whether the current chat connection uses a direct service route.</summary>
    public bool IsConnectedDirectly => current?.Connection.IsConnectedDirectly == true;

    /// <summary>The current connection state.</summary>
    public WebSocketConnectionState State
    {
        get
        {
            WebSocketConnectionState snapshot = state;
            return snapshot == WebSocketConnectionState.Connected && current?.Connection.Completion.IsCompleted == true
                ? WebSocketConnectionState.Disconnected : snapshot;
        }
    }

    /// <summary>Observes the current state and subsequent transitions in order until the socket is disposed.</summary>
    public async IAsyncEnumerable<WebSocketConnectionState> WatchStateAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var channel = Channel.CreateUnbounded<WebSocketConnectionState>(new UnboundedChannelOptions { SingleReader = true });
        lock (stateLock)
        {
            channel.Writer.TryWrite(state);
            if (stateCompleted)
                channel.Writer.TryComplete();
            else
                stateListeners.Add(channel.Writer);
        }

        try
        {
            await foreach (WebSocketConnectionState transition in channel.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
                yield return transition;
        }
        finally
        {
            lock (stateLock)
                stateListeners.Remove(channel.Writer);
        }
    }

    /// <summary>Opens the socket if a connection is needed.</summary>
    public async Task ConnectAsync(CancellationToken cancellationToken = default) =>
        _ = await GetConnectionAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Sends a framed HTTP request and receives the original service response.</summary>
    public async Task<ChatResponse> RequestAsync(HttpMethod method, string path, ReadOnlyMemory<byte>? body = null,
        IReadOnlyDictionary<string, string>? headers = null, CancellationToken cancellationToken = default)
    {
        LibSignalChatConnection adapter = await GetConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await adapter.SendAsync(method, path, body, headers, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends a framed HTTP request with an explicit response deadline.</summary>
    public async Task<ChatResponse> RequestWithTimeoutAsync(HttpMethod method, string path, TimeSpan timeout,
        ReadOnlyMemory<byte>? body = null, IReadOnlyDictionary<string, string>? headers = null,
        CancellationToken cancellationToken = default)
    {
        LibSignalChatConnection adapter = await GetConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await adapter.SendAsync(method, path, body, headers, cancellationToken, timeout).ConfigureAwait(false);
    }

    /// <summary>Runs a callback on an open chat connection or waits for an existing connection attempt.</summary>
    public async Task<TResult> RunWithChatConnectionAsync<TResult>(Func<ChatConnection, TResult> callback,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(callback);
        cancellationToken.ThrowIfCancellationRequested();
        ChatConnection? connection = current?.Connection;
        if (connection?.IsConnected != true)
        {
            Task<LibSignalChatConnection>? connecting;
            lock (connectionAttemptLock)
            {
                connection = current?.Connection;
                connecting = pendingConnection?.Task;
            }
            if (connection?.IsConnected != true && connecting is not null)
                connection = (await connecting.WaitAsync(cancellationToken).ConfigureAwait(false)).Connection;
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (connection?.IsConnected != true)
            throw new IOException("No open connection.");
        return callback(connection);
    }

    internal async Task<T> PollJsonAsync<T>(HttpMethod method, string path, TimeSpan? timeout, CancellationToken token)
    {
        LibSignalChatConnection adapter = await GetConnectionAsync(token).ConfigureAwait(false);
        ChatResponse response = await adapter.SendAsync(method, path, null, null, token, timeout).ConfigureAwait(false);
        if (response.StatusCode is < 200 or > 299 or 204)
            throw new ServiceStatusException(response);
        return ServiceResponseMapper.ReadJson<T>(response.Body);
    }

    internal static TimeSpan? LongPollingTimeout(int seconds) =>
        seconds > 0 ? TimeSpan.FromSeconds(Math.Min(seconds, uint.MaxValue / 1000)) : null;

    /// <summary>Decodes a JSON response from a service request.</summary>
    public async Task<T> RequestJsonAsync<T>(HttpMethod method, string path, object? body = null,
        SealedSendAuthorization? authorization = null, CancellationToken cancellationToken = default)
    {
        ChatResponse response = await SendJsonAsync(method, path, body, authorization, cancellationToken)
            .ConfigureAwait(false);
        return ServiceResponseMapper.ReadJson<T>(ServiceResponseMapper.EnsureStatus(response).Body);
    }

    /// <summary>Sends a service request with an optional JSON body and checks its status.</summary>
    public async Task SendJsonAsync(HttpMethod method, string path, object? body = null,
        CancellationToken cancellationToken = default) =>
        ServiceResponseMapper.EnsureStatus(await SendJsonAsync(method, path, body, null, cancellationToken)
            .ConfigureAwait(false));

    internal Task<ChatResponse> SendJsonAsync(HttpMethod method, string path, object? body,
        SealedSendAuthorization? authorization, CancellationToken token)
    {
        if (authorization is not null && IsIdentified)
            throw new InvalidOperationException("Sealed sender authorization requires an unauthenticated socket.");

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        ReadOnlyMemory<byte>? bytes = null;
        if (body is not null)
        {
            bytes = JsonSerializer.SerializeToUtf8Bytes(body, ServiceResponseMapper.JsonOptions);
            headers.Add("content-type", "application/json");
        }

        if (authorization is { Header: { } header, Value: { } value })
            headers.Add(header, value);
        return RequestAsync(method, path, bytes, headers, token);
    }

    /// <summary>Probes the service and reports the result to the health monitor.</summary>
    public async Task SendKeepAliveAsync(CancellationToken cancellationToken = default)
    {
        LibSignalChatConnection adapter = await GetConnectionAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await adapter.KeepAliveAsync(timeProvider, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception error) when (error is IOException or TimeoutException or System.Net.WebSockets.WebSocketException)
        {
            await lifecycle.WaitAsync().ConfigureAwait(false);
            try
            {
                if (ReferenceEquals(adapter, current))
                    await CloseConnectionAsync().ConfigureAwait(false);
            }
            finally
            {
                lifecycle.Release();
            }
            throw;
        }
    }

    /// <summary>Registers a named lease that keeps the socket open until removed.</summary>
    public async Task RegisterKeepAliveTokenAsync(string name, bool connect = true, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        await lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            keepAliveTokens.Add(name);
            idleTimer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        }
        finally
        {
            lifecycle.Release();
        }

        if (connect && canConnect())
            await ConnectAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Releases a named lease and restarts the idle deadline when the last lease is released.</summary>
    public async Task RemoveKeepAliveTokenAsync(string name, CancellationToken cancellationToken = default)
    {
        await lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (keepAliveTokens.Remove(name) && current is not null)
                ResetIdleDeadline();
        }
        finally
        {
            lifecycle.Release();
        }
    }

    /// <summary>Reads deliveries and queue-empty notifications on the existing connection. Use one reader.</summary>
    public IAsyncEnumerable<ChatEvent> ReadDeliveriesAsync(CancellationToken cancellationToken = default)
        => GetExistingConnection().ReadDeliveriesAsync(cancellationToken);

    /// <summary>
    /// Reads one delivery batch on the existing connection. The callback acknowledges messages after processing.
    /// Returns false when the server's queue-empty notification was read.
    /// </summary>
    public Task<bool> ReadMessageBatchAsync(int maximumSize, TimeSpan timeout,
        Func<IReadOnlyList<EnvelopeResponse>, CancellationToken, Task> process, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumSize);
        ArgumentNullException.ThrowIfNull(process);
        return GetExistingConnection().ReadBatchAsync(maximumSize, process, timeout, timeProvider, cancellationToken);
    }

    /// <summary>Closes the current connection. A later request can open another connection.</summary>
    public async Task DisconnectAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await BeginCloseAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await CloseConnectionAsync().ConfigureAwait(false);
        }
        finally
        {
            lifecycle.Release();
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await BeginCloseAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            if (disposed)
                return;
            disposed = true;
            idleTimer?.Dispose();
            await CloseConnectionAsync().ConfigureAwait(false);
        }
        finally
        {
            lock (stateLock)
            {
                stateCompleted = true;
                foreach (var listener in stateListeners)
                    listener.TryComplete();
                stateListeners.Clear();
            }
            lifecycle.Release();
        }
    }

    internal async Task<ChatConnection> GetChatConnectionAsync(CancellationToken token) =>
        (await GetConnectionAsync(token).ConfigureAwait(false)).Connection;

    private LibSignalChatConnection GetExistingConnection()
    {
        if (!canConnect())
            throw new WebSocketUnavailableException();
        return current ?? throw new IOException("No open connection.");
    }

    private Task<LibSignalChatConnection> GetConnectionAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        TaskCompletionSource<LibSignalChatConnection> pending;
        long generation;
        lock (connectionAttemptLock)
        {
            if (pendingConnection is { } existing)
                return existing.Task.WaitAsync(token);
            pending = pendingConnection = new(TaskCreationOptions.RunContinuationsAsynchronously);
            generation = connectionGeneration;
        }
        _ = ResolveConnectionAsync(pending, generation, token);
        return pending.Task;
    }

    private async Task ResolveConnectionAsync(TaskCompletionSource<LibSignalChatConnection> pending, long generation, CancellationToken token)
    {
        try
        {
            var connection = await OpenConnectionAsync(generation, token).ConfigureAwait(false);
            ClearPending();
            pending.TrySetResult(connection);
        }
        catch (OperationCanceledException error)
        {
            ClearPending();
            pending.TrySetCanceled(error.CancellationToken);
        }
        catch (Exception error)
        {
            ClearPending();
            pending.TrySetException(error);
        }

        void ClearPending()
        {
            lock (connectionAttemptLock)
                if (ReferenceEquals(pending, pendingConnection))
                    pendingConnection = null;
        }
    }

    private async Task<LibSignalChatConnection> OpenConnectionAsync(long generation, CancellationToken token)
    {
        await lifecycle.WaitAsync(token).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            lock (connectionAttemptLock)
                if (generation != connectionGeneration)
                    throw new OperationCanceledException("The pending service connection was disconnected.");
            if (!canConnect())
                throw new WebSocketUnavailableException();

            if (current is { Connection.IsConnected: true } existing)
            {
                ResetIdleDeadline();
                return existing;
            }

            await CloseConnectionAsync().ConfigureAwait(false);
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
            lock (connectionAttemptLock)
            {
                if (generation != connectionGeneration)
                    throw new OperationCanceledException("The pending service connection was disconnected.");
                connectionAttempt = attempt;
            }
            PublishState(WebSocketConnectionState.Connecting);
            try
            {
                ChatConnection connection = await factory(attempt.Token).ConfigureAwait(false);
                if (attempt.IsCancellationRequested)
                {
                    await connection.DisposeAsync().ConfigureAwait(false);
                    attempt.Token.ThrowIfCancellationRequested();
                }
                var adapter = new LibSignalChatConnection(connection, healthMonitor, IsIdentified);
                current = adapter;
                PublishState(WebSocketConnectionState.Connected);
                _ = ObserveCompletionAsync(adapter);
                ResetIdleDeadline();
                return adapter;
            }
            catch (SignalUpgradeException error) when (error.IsServerRejection)
            {
                PublishState(FailureState(error));
                var headers = error.Headers.SelectMany(pair => pair.Value.Select(value => $"{pair.Key}: {value}")).ToArray();
                throw new ServiceStatusException(new ChatResponse((int)error.StatusCode, null, headers, null));
            }
            catch (Exception error)
            {
                PublishState(FailureState(error));
                throw;
            }
            finally
            {
                lock (connectionAttemptLock)
                    connectionAttempt = null;
            }
        }
        finally
        {
            lifecycle.Release();
        }
    }

    private Task BeginCloseAsync(CancellationToken token)
    {
        lock (connectionAttemptLock)
        {
            connectionGeneration++;
            pendingConnection = null;
            Task entered = lifecycle.WaitAsync(token);
            if (connectionAttempt is { } attempt)
                _ = attempt.CancelAsync();
            return entered;
        }
    }

    private async Task ObserveCompletionAsync(LibSignalChatConnection adapter)
    {
        await ((Task)adapter.Connection.Completion).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        await lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (ReferenceEquals(adapter, current))
                PublishState(WebSocketConnectionState.Disconnected);
        }
        finally
        {
            lifecycle.Release();
        }
    }

    private void PublishState(WebSocketConnectionState next)
    {
        lock (stateLock)
        {
            if (state == next)
                return;
            state = next;
            foreach (var listener in stateListeners)
                listener.TryWrite(next);
        }
    }

    private void ResetIdleDeadline()
    {
        lastUse = timeProvider.GetTimestamp();
        if (keepAliveTokens.Count == 0)
            idleTimer?.Change(idleTimeout, Timeout.InfiniteTimeSpan);
    }

    private async Task ExpireIdleAsync()
    {
        await lifecycle.WaitAsync().ConfigureAwait(false);
        try
        {
            if (disposed || current is not { } adapter || keepAliveTokens.Count != 0)
                return;
            TimeSpan elapsed = timeProvider.GetElapsedTime(lastUse);
            if (elapsed < idleTimeout)
                idleTimer?.Change(idleTimeout - elapsed, Timeout.InfiniteTimeSpan);
            else if (adapter.HasPendingRequests || adapter.DeliveryInProgress && elapsed - idleTimeout < TimeSpan.FromMinutes(2))
                idleTimer?.Change(TimeSpan.FromSeconds(1), Timeout.InfiniteTimeSpan);
            else
                await CloseConnectionAsync().ConfigureAwait(false);
        }
        finally
        {
            lifecycle.Release();
        }
    }

    private async Task CloseConnectionAsync()
    {
        if (current is not { } adapter)
            return;
        if (adapter.Connection.IsConnected)
            PublishState(WebSocketConnectionState.Disconnecting);
        current = null;
        if (!disposed)
            idleTimer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        try
        {
            await adapter.DisposeAsync().ConfigureAwait(false);
        }
        finally
        {
            PublishState(WebSocketConnectionState.Disconnected);
        }
    }

    private static WebSocketConnectionState FailureState(Exception? error) => error switch
    {
        SignalUpgradeException { Kind: ChatFailureKind.DeviceDeregistered } or
            ChatDisconnectedException { Kind: ChatFailureKind.ConnectionInvalidated } =>
            WebSocketConnectionState.AuthenticationFailed,
        SignalUpgradeException { Kind: ChatFailureKind.AppExpired } => WebSocketConnectionState.RemoteDeprecated,
        null or OperationCanceledException => WebSocketConnectionState.Disconnected,
        _ => WebSocketConnectionState.Failed
    };
}

/// <summary>The caller's connection policy currently prevents opening the socket.</summary>
public sealed class WebSocketUnavailableException : IOException
{
    internal WebSocketUnavailableException() : base("The service WebSocket is unavailable.") { }
}
