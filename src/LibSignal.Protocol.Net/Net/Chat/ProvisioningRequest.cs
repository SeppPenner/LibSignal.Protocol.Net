// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/server_requests.rs (libsignal v0.110.0).

#nullable enable

using Google.Protobuf;
using LibSignal.Net.Grpc.TextSecure;
using LibSignal.Net.Proto.Chat;

namespace LibSignal.Net;

internal abstract record ProvisioningRequest
{
    internal sealed record Address(string Value) : ProvisioningRequest;
    internal sealed record Envelope(ByteString Value) : ProvisioningRequest;
    internal sealed record Rejected(Reason Error, string? Input = null, InvalidProtocolBufferException? Cause = null) : ProvisioningRequest;

    internal enum Reason { UnexpectedVerb, MissingPath, UnrecognizedPath, MalformedBody }

    internal static ProvisioningRequest Decode(WebSocketRequestMessage request)
    {
        if (request.Verb != "PUT")
            return new Rejected(Reason.UnexpectedVerb, request.Verb);
        if (request.Path == "/v1/message")
            return new Envelope(request.Body);
        if (request.Path == "")
            return new Rejected(Reason.MissingPath);
        if (request.Path != "/v1/address")
            return new Rejected(Reason.UnrecognizedPath, request.Path);

        try
        {
            return new Address(ProvisioningAddress.Parser.ParseFrom(request.Body).Address);
        }
        catch (InvalidProtocolBufferException error)
        {
            return new Rejected(Reason.MalformedBody, Cause: error);
        }
    }
}
