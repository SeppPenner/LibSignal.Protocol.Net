// SPDX-License-Identifier: AGPL-3.0-only
// Follows rust/net/grpc/proto/org/signal/chat/provisioning.proto (libsignal v0.110.0).

using System.Security.Cryptography;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Net.Grpc.Errors;
using LibSignal.Net.Grpc.Provisioning;
using LibSignal.Provisioning;
using Microsoft.AspNetCore.Http;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    private readonly Dictionary<ByteString, HybridProvisioningStream> hybridProvisioning = [];

    private async Task ProvisioningGrpcAsync(HttpContext context, string path, ReadOnlyMemory<byte> body)
    {
        var authorization = context.Request.Headers.Authorization;
        if (path == "/org.signal.chat.provisioning.ProvisioningAnonymous/OpenProvisioningSession")
        {
            var request = OpenProvisioningSessionRequest.Parser.ParseFrom(body.Span);
            if (authorization.Count != 0 || request.PublicKey.Length != ProvisioningCipherV2.PublicKeySize)
                await WriteGrpcReplyAsync(context, authorization.Count == 0 ? 3 : 7, null);
            else
                await OpenHybridProvisioningStreamAsync(context, request.PublicKey);
            return;
        }

        Device? device;
        lock (gate)
            device = Authenticate(authorization.ToString());
        if (device is null)
        {
            await WriteGrpcReplyAsync(context, 16, null);
            return;
        }

        switch (path)
        {
            case "/org.signal.chat.provisioning.Provisioning/GetProvisioningPublicKey":
            {
                var request = GetProvisioningPublicKeyRequest.Parser.ParseFrom(body.Span);
                if (request.Address.Length != 16)
                {
                    await WriteGrpcReplyAsync(context, 3, null);
                    return;
                }
                var session = FindHybridProvisioningStream(request.Address);
                await WriteGrpcReplyAsync(context, 0, session is null
                    ? new GetProvisioningPublicKeyResponse { NotFound = new NotFound() }
                    : new GetProvisioningPublicKeyResponse { PublicKey = session.PublicKey });
                break;
            }
            case "/org.signal.chat.provisioning.Provisioning/SendProvisioningMessage":
            {
                var request = SendProvisioningMessageRequest.Parser.ParseFrom(body.Span);
                if (request.Address.Length != 16 || request.Message.Length > 96 * 1024)
                {
                    await WriteGrpcReplyAsync(context, 3, null);
                    return;
                }
                var session = FindHybridProvisioningStream(request.Address);
                bool sent = session is not null && session.Envelope.TrySetResult(request.Message) &&
                    await session.Delivered.Task.WaitAsync(context.RequestAborted);
                await WriteGrpcReplyAsync(context, 0, sent
                    ? new SendProvisioningMessageResponse { Success = new Empty() }
                    : new SendProvisioningMessageResponse { NotFound = new NotFound() });
                break;
            }
            default:
                await WriteGrpcReplyAsync(context, 12, null);
                break;
        }
    }

    private HybridProvisioningStream? FindHybridProvisioningStream(ByteString address)
    {
        lock (gate)
            return hybridProvisioning.GetValueOrDefault(address);
    }

    private async Task OpenHybridProvisioningStreamAsync(HttpContext context, ByteString publicKey)
    {
        var address = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(16));
        var stream = new HybridProvisioningStream(publicKey);
        lock (gate)
            hybridProvisioning.Add(address, stream);
        try
        {
            context.Response.ContentType = "application/grpc";
            await WriteGrpcFrameAsync(context, new ProvisioningSessionEvent { Address = address });
            await context.Response.Body.FlushAsync(context.RequestAborted);
            var envelope = await stream.Envelope.Task.WaitAsync(context.RequestAborted);
            await WriteGrpcFrameAsync(context, new ProvisioningSessionEvent { Message = envelope });
            context.Response.AppendTrailer("grpc-status", "0");
            await context.Response.CompleteAsync();
            stream.Delivered.TrySetResult(true);
        }
        finally
        {
            lock (gate)
                hybridProvisioning.Remove(address);
            stream.Delivered.TrySetResult(false);
        }
    }

    private sealed record HybridProvisioningStream(ByteString PublicKey)
    {
        internal TaskCompletionSource<ByteString> Envelope { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource<bool> Delivered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
