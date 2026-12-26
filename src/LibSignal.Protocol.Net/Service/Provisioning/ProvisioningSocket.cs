// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/provisioning/ProvisioningSocket.kt
// and ProvisioningMessage.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.Provisioning;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto.Provisioning;
using LibSignal.Service.Proto.Registration;

namespace LibSignal.Service.Provisioning;

/// <summary>A base64-encoded provisioning envelope submitted to the primary device's provisioning endpoint.</summary>
/// <param name="Body">The encrypted envelope encoded as padded base64.</param>
public sealed record ProvisioningMessage(string Body);

/// <summary>Receives an address and an encrypted message on the secondary device's provisional socket.</summary>
public sealed class ProvisioningSocket : IAsyncDisposable
{
    private static readonly TimeSpan AddressTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(90);
    private readonly TaskCompletionSource<string> address = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource stop = new();
    private readonly SecondaryProvisioningCipher cipher = SecondaryProvisioningCipher.Generate();
    private readonly LibSignal.Net.SignalWebSocket transport;
    private readonly TimeProvider timeProvider;
    private readonly SemaphoreSlim sending = new(1, 1);
    private readonly Task<ByteString> envelope;
    private readonly Task keepAlive;
    private int disposed;
    private int transportClosed;

    private ProvisioningSocket(LibSignal.Net.SignalWebSocket transport, TimeProvider timeProvider)
    {
        this.transport = transport;
        this.timeProvider = timeProvider;
        envelope = ReceiveEnvelopeAsync(stop.Token);
        keepAlive = SendKeepAlivesAsync(stop.Token);
    }

    /// <summary>Opens a provisional WebSocket at the selected service authority with Signal networking options.</summary>
    public static async Task<ProvisioningSocket> ConnectAsync(Uri authority, SignalNetworkOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authority);
        if (authority is not { IsAbsoluteUri: true, Scheme: "https", UserInfo.Length: 0 })
            throw new ArgumentException("Expected an HTTPS service authority.", nameof(authority));
        options ??= new SignalNetworkOptions();
        var uri = new UriBuilder(authority) { Scheme = "wss", Path = "/v1/websocket/provisioning/", Query = "", Fragment = "" }.Uri;
        var transport = await LibSignal.Net.SignalWebSocket.ConnectAsync(uri, new SignalSockets(options, []),
            options, new Dictionary<string, string>(), cancellationToken).ConfigureAwait(false);
        return new(transport, options.TimeProvider);
    }

    /// <summary>Opens the hybrid post-quantum provisioning session over the provisioning gRPC stream.</summary>
    public static SignalProvisioningSession OpenPostQuantumSession(SignalGrpcClient client, ProvisioningType type,
        CancellationToken cancellationToken = default) => client.OpenProvisioningSession(type, cancellationToken);

    /// <summary>Builds the link-device QR URI for the address allocated by the service.</summary>
    public Task<Uri> GetLinkUriAsync(bool linkAndSync, CancellationToken cancellationToken = default) =>
        GetUriAsync("linkdevice", linkAndSync ? "backup5,nopni,nopni2" : "nopni,nopni2", cancellationToken);

    /// <summary>Builds the re-registration QR URI for the address allocated by the service.</summary>
    public Task<Uri> GetReregistrationUriAsync(CancellationToken cancellationToken = default) =>
        GetUriAsync("rereg", "nopni", cancellationToken);

    /// <summary>Receives and decrypts a linked-device provisioning message.</summary>
    public async Task<ProvisionMessage> ReceiveLinkMessageAsync(CancellationToken cancellationToken = default) =>
        cipher.DecryptProvisionEnvelope((await envelope.WaitAsync(cancellationToken).ConfigureAwait(false)).Span);

    /// <summary>Receives and decrypts a registration provisioning message.</summary>
    public async Task<RegistrationProvisionMessage> ReceiveRegistrationMessageAsync(CancellationToken cancellationToken = default) =>
        cipher.DecryptRegistrationProvisionEnvelope((await envelope.WaitAsync(cancellationToken).ConfigureAwait(false)).Span);

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        try
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await CloseTransportAsync(notifyPeer: false).ConfigureAwait(false);
            await keepAlive.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            await ((Task)envelope).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        finally
        {
            stop.Dispose();
            sending.Dispose();
        }
    }

    private async Task<Uri> GetUriAsync(string host, string capabilities, CancellationToken token)
    {
        string id = Uri.EscapeDataString(await address.Task.WaitAsync(token).ConfigureAwait(false));
        string key = Uri.EscapeDataString(Convert.ToBase64String(cipher.GetPublicKey()).TrimEnd('='));
        return new Uri($"sgnl://{host}?uuid={id}&pub_key={key}&capabilities={capabilities}");
    }

    private async Task<ByteString> ReceiveEnvelopeAsync(CancellationToken token)
    {
        using var lifetime = new CancellationTokenSource(Lifetime, timeProvider);
        using var deadline = new CancellationTokenSource(AddressTimeout, timeProvider);
        using var session = CancellationTokenSource.CreateLinkedTokenSource(token, lifetime.Token);
        using var addressDeadline = CancellationTokenSource.CreateLinkedTokenSource(session.Token, deadline.Token);
        Task<EnclaveFrame>? pendingRead = null;
        try
        {
            while (true)
            {
                CancellationToken receiveToken = address.Task.IsCompletedSuccessfully ? session.Token : addressDeadline.Token;
                // Expiration cancels the wait so we can send a close frame before disposing the socket.
                pendingRead = transport.ReceiveAsync(token).AsTask();
                EnclaveFrame frame = await pendingRead.WaitAsync(receiveToken).ConfigureAwait(false);
                pendingRead = null;
                if (frame.Type != WebSocketMessageType.Binary)
                    throw new IOException("The provisioning socket closed or sent a non-binary message.");

                WebSocketMessage message = ServiceResponseMapper.ReadProto(frame.Payload, WebSocketMessage.Parser);
                if (message.Type != WebSocketMessage.Types.Type.Request || message.Request is not { } request)
                    continue;

                await SendAsync(new WebSocketMessage
                {
                    Type = WebSocketMessage.Types.Type.Response,
                    Response = new WebSocketResponseMessage { Id = request.Id, Status = 200, Message = "OK" }
                }, receiveToken).ConfigureAwait(false);

                if (!request.HasBody)
                    continue;
                switch (ProvisioningRequest.Decode(request))
                {
                    case ProvisioningRequest.Rejected { Error: ProvisioningRequest.Reason.MalformedBody } error:
                        throw new MalformedServiceResponseException("The service returned malformed protobuf.", error.Cause);
                    case ProvisioningRequest.Address { Value.Length: 0 }:
                        throw new MalformedServiceResponseException("The provisioning address is missing.");
                    case ProvisioningRequest.Address received:
                        address.TrySetResult(received.Value);
                        break;
                    case ProvisioningRequest.Envelope received when address.Task.IsCompletedSuccessfully:
                        return received.Value;
                }
            }
        }
        catch (OperationCanceledException error) when (!token.IsCancellationRequested)
        {
            var timeout = new TimeoutException(address.Task.IsCompletedSuccessfully
                ? "No provisioning message arrived before the socket expired." : "No provisioning address arrived.", error);
            await CloseTransportAsync(notifyPeer: true).ConfigureAwait(false);
            address.TrySetException(timeout);
            throw timeout;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            address.TrySetCanceled(token);
            throw;
        }
        catch (Exception error)
        {
            address.TrySetException(error);
            throw;
        }
        finally
        {
            if (pendingRead is not null)
                await ((Task)pendingRead).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private async Task CloseTransportAsync(bool notifyPeer)
    {
        if (Interlocked.Exchange(ref transportClosed, 1) != 0)
            return;

        try
        {
            if (notifyPeer)
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(1));
                await sending.WaitAsync(deadline.Token).ConfigureAwait(false);
                try
                {
                    await transport.CloseOutputAsync(deadline.Token).ConfigureAwait(false);
                }
                finally
                {
                    sending.Release();
                }
            }
        }
        catch (Exception error) when (error is IOException or WebSocketException or OperationCanceledException)
        {
        }
        finally
        {
            await transport.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task SendKeepAlivesAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30), timeProvider);
        while (!envelope.IsCompleted && await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
        {
            if (envelope.IsCompleted)
                return;
            await SendAsync(new WebSocketMessage
            {
                Type = WebSocketMessage.Types.Type.Request,
                Request = new WebSocketRequestMessage
                {
                    Id = (ulong)timeProvider.GetUtcNow().ToUnixTimeMilliseconds(),
                    Verb = "GET",
                    Path = "/v1/keepalive"
                }
            }, token).ConfigureAwait(false);
        }
    }

    private async Task SendAsync(WebSocketMessage message, CancellationToken token)
    {
        await sending.WaitAsync(token).ConfigureAwait(false);
        try
        {
            await transport.SendAsync(message.ToByteArray(), token).ConfigureAwait(false);
        }
        finally
        {
            sending.Release();
        }
    }
}
