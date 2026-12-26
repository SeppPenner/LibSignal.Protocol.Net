// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/provisioning.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Provisioning;
using ProvisioningRpc = LibSignal.Net.Grpc.Provisioning;

namespace LibSignal.Net;

/// <summary>Identifies a service or verification error while provisioning a peer.</summary>
public enum ProvisioningPeerError
{
    /// <summary>The provisioning address does not identify an open session.</summary>
    AddressNotFound,
    /// <summary>The supplied public key does not match the hash received from the secondary device.</summary>
    PublicKeyMismatch,
}

/// <summary>Identifies a failure while receiving a provisioning message from the primary device.</summary>
public enum ProvisioningReceiveError
{
    /// <summary>The server ended the provisioning session before the primary sent the message.</summary>
    SessionExpired,
    /// <summary>The primary sent an envelope that failed parsing or authentication.</summary>
    InvalidEnvelope,
}

/// <summary>The values the secondary device transfers to the primary device in its provisioning QR code.</summary>
/// <param name="Address">The server-assigned provisioning session address.</param>
/// <param name="PublicKeyHash">The hash used to verify the secondary device's public key.</param>
/// <param name="PresharedKey">A copy of the short-lived preshared provisioning secret.</param>
public sealed record ProvisioningQrCode(ByteString Address, byte[] PublicKeyHash, byte[] PresharedKey);

/// <summary>Holds the secondary device's receive state and reads its provisioning session events.</summary>
public sealed class SignalProvisioningSession : IAsyncDisposable
{
    private readonly ProvisioningCipherV2 cipher;
    private readonly CancellationTokenSource stop;
    private readonly IAsyncEnumerator<ProvisioningRpc.ProvisioningSessionEvent> events;
    private readonly EventSequence sequence = new();
    private readonly SemaphoreSlim operation = new(1, 1);
    private ByteString? address;
    private bool finished;
    private int disposing;

    internal SignalProvisioningSession(SignalGrpcClient client, ProvisioningCipherV2 cipher, CancellationToken cancellationToken)
    {
        this.cipher = cipher;
        stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        events = client.OpenProvisioningSessionAsync(new ProvisioningRpc.OpenProvisioningSessionRequest
        {
            PublicKey = ByteString.CopyFrom(cipher.GetPublicKey()),
        }, stop.Token).GetAsyncEnumerator();
    }

    /// <summary>Waits for the assigned provisioning address and returns the QR-code values.</summary>
    public async Task<ProvisioningQrCode> GetQrCodeAsync()
    {
        await operation.WaitAsync().ConfigureAwait(false);
        try
        {
            CheckAvailability();
            if (address is null)
            {
                var next = await ReadEventAsync("an address").ConfigureAwait(false);
                address = next.Address;
            }
            return new ProvisioningQrCode(address, cipher.GetPublicKeyHash(), cipher.GetPresharedKey());
        }
        catch
        {
            await FinishAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            operation.Release();
        }
    }

    /// <summary>Receives and decrypts one envelope after obtaining the provisioning QR-code values.</summary>
    public async Task<DecryptedProvisioningMessage> ReceiveAsync()
    {
        await operation.WaitAsync().ConfigureAwait(false);
        try
        {
            CheckAvailability();
            if (address is null)
                throw new InvalidOperationException("Obtain the provisioning QR-code values before receiving the envelope.");
            var next = await ReadEventAsync("an envelope").ConfigureAwait(false);
            try
            {
                return cipher.Decrypt(next.Message.Span);
            }
            catch (ProvisioningException error)
            {
                throw new SignalServiceException<ProvisioningReceiveError>(ProvisioningReceiveError.InvalidEnvelope, error);
            }
        }
        finally
        {
            try
            {
                await FinishAsync().ConfigureAwait(false);
            }
            finally
            {
                operation.Release();
            }
        }
    }

    /// <summary>Closes the provisioning stream and erases the secondary device's receive secrets.</summary>
    public async ValueTask DisposeAsync()
    {
        bool first = Interlocked.Exchange(ref disposing, 1) == 0;
        if (first)
            await stop.CancelAsync().ConfigureAwait(false);
        await operation.WaitAsync().ConfigureAwait(false);
        try
        {
            await FinishAsync().ConfigureAwait(false);
        }
        finally
        {
            if (first)
                stop.Dispose();
            operation.Release();
        }
    }

    private void CheckAvailability() => ObjectDisposedException.ThrowIf(finished || Volatile.Read(ref disposing) != 0, this);

    private async ValueTask FinishAsync()
    {
        if (finished)
            return;
        finished = true;
        cipher.Dispose();
        await events.DisposeAsync().ConfigureAwait(false);
    }

    private async Task<ProvisioningRpc.ProvisioningSessionEvent> ReadEventAsync(string expected)
    {
        try
        {
            if (!await events.MoveNextAsync().ConfigureAwait(false))
                throw new InvalidDataException($"The provisioning session closed before sending {expected}.");
        }
        catch (SignalGrpcException error) when (error.ServerReason == "STREAM_CLOSED")
        {
            var details = error.Details.Where(detail => SignalGrpcStatus.IsType(detail,
                ProvisioningRpc.ProvisioningSessionStreamClosed.Descriptor.FullName)).ToArray();
            if (details.Length != 1)
                throw new InvalidDataException("The provisioning stream closed without a single closure reason.", error);
            ProvisioningRpc.ProvisioningSessionStreamClosed reason;
            try
            {
                reason = ProvisioningRpc.ProvisioningSessionStreamClosed.Parser.ParseFrom(details[0].Value);
            }
            catch (InvalidProtocolBufferException parseError)
            {
                throw new InvalidDataException("Malformed provisioning closure reason.", parseError);
            }
            if (reason.Timeout is null)
                throw new InvalidDataException("Missing provisioning closure reason.", error);
            throw new SignalServiceException<ProvisioningReceiveError>(ProvisioningReceiveError.SessionExpired, error);
        }
        return sequence.Accept(events.Current);
    }

    internal sealed class EventSequence
    {
        private enum State { AwaitingAddress, AwaitingEnvelope, Finished }

        private State state;

        internal ProvisioningRpc.ProvisioningSessionEvent Accept(ProvisioningRpc.ProvisioningSessionEvent item)
        {
            switch (item.ResponseCase)
            {
                case ProvisioningRpc.ProvisioningSessionEvent.ResponseOneofCase.Address:
                    if (state != State.AwaitingAddress)
                        throw new InvalidDataException("Received a second provisioning address.");
                    if (item.Address.Length != 16)
                        throw new InvalidDataException($"Malformed provisioning address ({item.Address.Length} bytes).");
                    state = State.AwaitingEnvelope;
                    break;
                case ProvisioningRpc.ProvisioningSessionEvent.ResponseOneofCase.Message:
                    if (state == State.AwaitingAddress)
                        throw new InvalidDataException("Received a provisioning envelope before the address.");
                    if (state == State.Finished)
                        throw new InvalidDataException("Received a second provisioning envelope.");
                    state = State.Finished;
                    break;
                default:
                    throw new InvalidDataException("The provisioning session event has no contents.");
            }
            return item;
        }
    }
}

public sealed partial class SignalGrpcClient
{
    /// <summary>Generates fresh provisioning secrets and creates the secondary device's gRPC session.</summary>
    public SignalProvisioningSession OpenProvisioningSession(ProvisioningType type, CancellationToken cancellationToken = default) =>
        new(this, ProvisioningCipherV2.Generate(type), cancellationToken);

    /// <summary>Fetches a provisioning public key and verifies it against the secondary device's QR-code hash.</summary>
    public async Task<ByteString> GetProvisioningPublicKeyAsync(ReadOnlyMemory<byte> address,
        ReadOnlyMemory<byte> expectedPublicKeyHash, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(address.Length, 16, nameof(address));
        ArgumentOutOfRangeException.ThrowIfNotEqual(expectedPublicKeyHash.Length, 32, nameof(expectedPublicKeyHash));
        var response = await GetProvisioningPublicKeyAsync(new ProvisioningRpc.GetProvisioningPublicKeyRequest
        {
            Address = ByteString.CopyFrom(address.Span),
        }, cancellationToken).ConfigureAwait(false);
        if (response.NotFound is not null)
            throw new SignalServiceException<ProvisioningPeerError>(ProvisioningPeerError.AddressNotFound);
        if (response.ResponseCase != ProvisioningRpc.GetProvisioningPublicKeyResponse.ResponseOneofCase.PublicKey)
            throw new InvalidDataException("Missing provisioning public key response.");
        ByteString key = response.PublicKey;
        if (key.Length != ProvisioningCipherV2.PublicKeySize)
            throw new InvalidDataException($"Malformed provisioning public key ({key.Length} bytes).");
        if (!ProvisioningCipherV2.PublicKeyHashMatches(key.Span, expectedPublicKeyHash.Span))
            throw new SignalServiceException<ProvisioningPeerError>(ProvisioningPeerError.PublicKeyMismatch);
        return key;
    }

    /// <summary>Sends an encrypted provisioning envelope to the specified secondary-device session.</summary>
    public async Task SendProvisioningMessageAsync(ReadOnlyMemory<byte> address, ReadOnlyMemory<byte> envelope,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(address.Length, 16, nameof(address));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(envelope.Length, 96 * 1024, nameof(envelope));
        var response = await SendProvisioningMessageAsync(new ProvisioningRpc.SendProvisioningMessageRequest
        {
            Address = ByteString.CopyFrom(address.Span),
            Message = ByteString.CopyFrom(envelope.Span),
        }, cancellationToken).ConfigureAwait(false);
        if (response.Success is not null)
            return;
        if (response.NotFound is not null)
            throw new SignalServiceException<ProvisioningPeerError>(ProvisioningPeerError.AddressNotFound);
        throw new InvalidDataException("Missing send provisioning message response.");
    }
}
