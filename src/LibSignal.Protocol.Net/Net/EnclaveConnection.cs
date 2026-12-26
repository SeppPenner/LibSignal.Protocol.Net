// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/enclave.rs, rust/net/src/svr.rs and rust/net/infra/src/ws/attested.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Attest;

namespace LibSignal.Net;

/// <summary>A complete WebSocket message or a close event from an enclave transport.</summary>
/// <param name="Type">The WebSocket message type.</param>
/// <param name="Payload">The message bytes.</param>
/// <param name="CloseCode">The close code reported by the transport. The platform WebSocket reports 1000 for an empty close frame.</param>
/// <param name="CloseReason">The close reason reported by the transport, if available.</param>
public sealed record EnclaveFrame(WebSocketMessageType Type, ReadOnlyMemory<byte> Payload = default,
    ushort? CloseCode = null, string? CloseReason = null);

/// <summary>A transport for complete binary WebSocket messages and close events.</summary>
public interface IEnclaveTransport : IAsyncDisposable
{
    /// <summary>Sends one complete binary WebSocket message.</summary>
    ValueTask SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken = default);

    /// <summary>Receives one reassembled message or a close event.</summary>
    ValueTask<EnclaveFrame> ReceiveAsync(CancellationToken cancellationToken = default);
}

/// <summary>A request-reply connection that authenticates and encrypts the WebSocket messages with Noise.</summary>
public sealed class EnclaveConnection : IAsyncDisposable
{
    private readonly IEnclaveTransport transport;
    private readonly ClientConnection connection;
    private readonly SemaphoreSlim operation = new(1, 1);
    private int disposed;

    internal EnclaveConnection(IEnclaveTransport transport, ClientConnection connection)
    {
        this.transport = transport;
        this.connection = connection;
    }

    /// <summary>Receives evidence, authenticates it with the supplied policy, and completes the enclave handshake.</summary>
    /// <remarks>The returned connection owns the transport. If the handshake fails, the transport is disposed.</remarks>
    public static async Task<EnclaveConnection> ConnectAsync(IEnclaveTransport transport,
        Func<ReadOnlyMemory<byte>, EnclaveHandshake> authenticate, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(authenticate);
        try
        {
            EnclaveFrame evidence = await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            using EnclaveHandshake handshake = authenticate(BinaryPayload(evidence));
            await transport.SendAsync(handshake.GetInitialRequest(), cancellationToken).ConfigureAwait(false);
            EnclaveFrame response = await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            return new EnclaveConnection(transport, handshake.Complete(BinaryPayload(response).Span));
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Returns the Noise handshake hash for channel binding.</summary>
    public byte[] GetHandshakeHash() => connection.GetHandshakeHash();

    /// <summary>Sends a request and receives the next authenticated binary response.</summary>
    public async Task<ReadOnlyMemory<byte>> ExchangeAsync(ReadOnlyMemory<byte> request,
        CancellationToken cancellationToken = default)
    {
        await operation.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await SendAsync(request, cancellationToken).ConfigureAwait(false);
            EnclaveFrame response = await ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (response.Type == WebSocketMessageType.Close)
                throw new EnclaveClosedException();
            return BinaryPayload(response);
        }
        finally
        {
            operation.Release();
        }
    }

    internal async Task<T> ExchangeAsync<T>(ReadOnlyMemory<byte> request, MessageParser<T> parser,
        CancellationToken cancellationToken) where T : IMessage<T>
    {
        ReadOnlyMemory<byte> response = await ExchangeAsync(request, cancellationToken).ConfigureAwait(false);
        return parser.ParseFrom(response.Span);
    }

    internal async ValueTask SendAsync(ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed != 0, this);
        try
        {
            await transport.SendAsync(connection.Send(message.Span), cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal async ValueTask<EnclaveFrame> ReceiveAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed != 0, this);
        try
        {
            EnclaveFrame frame = await transport.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (frame.Type == WebSocketMessageType.Close)
                return frame;
            return frame with { Payload = connection.Receive(BinaryPayload(frame).Span) };
        }
        catch
        {
            await DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static ReadOnlyMemory<byte> BinaryPayload(EnclaveFrame frame) => frame.Type switch
    {
        WebSocketMessageType.Binary => frame.Payload,
        WebSocketMessageType.Text => throw new IOException("Received a text frame from the enclave."),
        _ => throw new IOException("The enclave closed the connection before sending a response."),
    };

    /// <summary>Erases the transport keys and releases the underlying WebSocket transport.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        connection.Dispose();
        await transport.DisposeAsync().ConfigureAwait(false);
    }
}

internal sealed class EnclaveClosedException() : IOException("The enclave closed the connection before sending a response.");

/// <summary>The request paths used by libsignal's enclave services.</summary>
public static class EnclaveEndpoint
{
    /// <summary>Builds the path for a CDSI enclave measurement.</summary>
    public static string CdsiPath(ReadOnlySpan<byte> measurement) => $"/v1/{Convert.ToHexStringLower(measurement)}/discovery";

    /// <summary>Builds the path for an SGX secure recovery enclave measurement.</summary>
    public static string SgxPath(ReadOnlySpan<byte> measurement) => $"/v1/{Convert.ToHexStringLower(measurement)}";

    /// <summary>Builds the path for a Nitro secure recovery enclave identifier.</summary>
    public static string NitroPath(string identifier) => $"/v1/{Uri.EscapeDataString(identifier)}";
}
