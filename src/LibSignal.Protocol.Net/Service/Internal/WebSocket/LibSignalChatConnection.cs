// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/websocket/LibSignalChatConnection.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Service.Messages;
using LibSignal.Service.WebSocket;

namespace LibSignal.Service;

internal sealed class LibSignalChatConnection : IAsyncDisposable
{
    private readonly CancellationTokenSource stop = new();
    private readonly Channel<ChatEvent> deliveries = Channel.CreateBounded<ChatEvent>(1024);
    private readonly IHealthMonitor? healthMonitor;
    private readonly bool identified;
    private readonly Task notifications;
    private int queueDrained;
    private int pendingDeliveries;
    private int pendingRequests;
    private int pendingBatches;

    internal LibSignalChatConnection(ChatConnection connection, IHealthMonitor? healthMonitor, bool identified)
    {
        Connection = connection;
        this.healthMonitor = healthMonitor;
        this.identified = identified;
        notifications = ForwardEventsAsync(stop.Token);
    }

    internal ChatConnection Connection { get; }

    internal bool HasPendingRequests => Volatile.Read(ref pendingRequests) != 0;

    internal bool DeliveryInProgress => identified &&
        (Volatile.Read(ref queueDrained) == 0 || Volatile.Read(ref pendingDeliveries) != 0 ||
            Volatile.Read(ref pendingBatches) != 0);

    internal IAsyncEnumerable<ChatEvent> ReadDeliveriesAsync(CancellationToken token) =>
        deliveries.Reader.ReadAllAsync(token);

    internal async Task<bool> ReadBatchAsync(int size, Func<IReadOnlyList<EnvelopeResponse>, CancellationToken, Task> process,
        TimeSpan timeout, TimeProvider timeProvider, CancellationToken token)
    {
        var batch = new List<EnvelopeResponse>();
        ChatEvent first;
        using (var deadline = new CancellationTokenSource(timeout, timeProvider))
        using (var read = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token))
        {
            try
            {
                first = await deliveries.Reader.ReadAsync(read.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException error) when (!token.IsCancellationRequested)
            {
                throw new TimeoutException("Timed out waiting for a delivery.", error);
            }
            catch (ChannelClosedException error)
            {
                if (error.InnerException is { } cause)
                    ExceptionDispatchInfo.Throw(cause);
                throw new IOException("The delivery connection closed.", error);
            }
        }

        ChatEvent? next = first;
        while (next is ChatIncomingMessage delivery)
        {
            batch.Add(EnvelopeResponse.FromDelivery(delivery));
            if (batch.Count == size || !deliveries.Reader.TryRead(out next))
                break;
        }

        if (batch.Count > 0)
        {
            Interlocked.Increment(ref pendingBatches);
            try
            {
                await process(batch.AsReadOnly(), token).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref pendingBatches);
            }
        }
        return next is not ChatQueueEmpty;
    }

    internal async Task<ChatResponse> SendAsync(HttpMethod method, string path, ReadOnlyMemory<byte>? body,
        IReadOnlyDictionary<string, string>? headers, CancellationToken token, TimeSpan? responseTimeout = null)
    {
        Interlocked.Increment(ref pendingRequests);
        try
        {
            ChatResponse response = await Connection.SendAsync(method, path, body, headers, responseTimeout, token).ConfigureAwait(false);
            if (response.StatusCode is >= 400 and < 600)
                healthMonitor?.OnMessageError(response.StatusCode, identified);
            return response;
        }
        finally
        {
            Interlocked.Decrement(ref pendingRequests);
        }
    }

    internal async Task KeepAliveAsync(TimeProvider timeProvider, CancellationToken token)
    {
        long sent = timeProvider.GetUtcNow().ToUnixTimeMilliseconds();
        ChatResponse response = await SendAsync(HttpMethod.Get, "/v1/keepalive", null, null, token).ConfigureAwait(false);
        if (response.StatusCode is >= 200 and < 300)
            healthMonitor?.OnKeepAliveResponse(sent, identified);
    }

    private async Task ForwardEventsAsync(CancellationToken token)
    {
        try
        {
            await foreach (ChatEvent item in Connection.ReadEventsAsync(token).ConfigureAwait(false))
            {
                switch (item)
                {
                    case ChatAlerts alerts:
                        healthMonitor?.OnReceivedAlerts(alerts.Alerts, identified);
                        break;
                    case ChatServerTimestamp timestamp:
                        healthMonitor?.OnServerTimestamp(timestamp.Timestamp, identified);
                        break;
                    case ChatIncomingMessage delivery:
                        Interlocked.Increment(ref pendingDeliveries);
                        await deliveries.Writer.WriteAsync(delivery with
                        {
                            AcknowledgeAsync = async (status, cancellation) =>
                            {
                                await delivery.AcknowledgeAsync(status, cancellation).ConfigureAwait(false);
                                Interlocked.Decrement(ref pendingDeliveries);
                            }
                        }, token).ConfigureAwait(false);
                        break;
                    case ChatQueueEmpty:
                        Volatile.Write(ref queueDrained, 1);
                        await deliveries.Writer.WriteAsync(item, token).ConfigureAwait(false);
                        break;
                    case ChatServerRequest:
                        break;
                    default:
                        await deliveries.Writer.WriteAsync(item, token).ConfigureAwait(false);
                        break;
                }
            }

            deliveries.Writer.TryComplete();
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            deliveries.Writer.TryComplete();
        }
        catch (Exception error)
        {
            deliveries.Writer.TryComplete(error);
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await stop.CancelAsync().ConfigureAwait(false);
        await Connection.DisposeAsync().ConfigureAwait(false);
        await notifications.ConfigureAwait(false);
        stop.Dispose();
    }
}
