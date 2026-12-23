// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/messages.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Core;
using Common = LibSignal.Net.Grpc.Common;
using Messages = LibSignal.Net.Grpc.Messages;

namespace LibSignal.Net;

public sealed partial class ChatConnection
{
    private const string MessagesRpc = "/org.signal.chat.messages.Messages/";
    private const string AnonymousMessagesRpc = "/org.signal.chat.messages.MessagesAnonymous/";

    /// <summary>Sends unsealed synchronization messages to other devices on the caller's account.</summary>
    public Task SendSyncMessageAsync(Aci ownAci, ulong timestamp, IReadOnlyList<ChatDeviceMessage> messages,
        bool urgent = true, CancellationToken cancellationToken = default) =>
        SendSingleAsync(ownAci.ToServiceId(), timestamp, messages, null, false, urgent, cancellationToken, sync: true);

    internal static Common.ServiceIdentifier ToGrpcServiceId(ServiceId id) => new()
    {
        IdentityType = id.Kind == ServiceIdKind.Aci ? Common.IdentityType.Aci : Common.IdentityType.Pni,
        Uuid = ByteString.CopyFrom(id.Uuid.ToByteArray(bigEndian: true)),
    };

    internal static ServiceId ParseGrpcServiceId(Common.ServiceIdentifier? identifier)
    {
        if (identifier is null || identifier.Uuid.Length != 16)
            throw new InvalidDataException("Missing or invalid gRPC service identifier.");
        ServiceIdKind kind = identifier.IdentityType switch
        {
            Common.IdentityType.Aci => ServiceIdKind.Aci,
            Common.IdentityType.Pni => ServiceIdKind.Pni,
            _ => throw new InvalidDataException("Unknown service identifier type."),
        };
        return new ServiceId(kind, new Guid(identifier.Uuid.Span, bigEndian: true));
    }

    private static async Task SendSingleGrpcAsync(SignalGrpcClient grpc, ServiceId destination, ulong timestamp,
        IReadOnlyList<ChatDeviceMessage> messages, SealedSendAuthorization? authorization, bool onlineOnly,
        bool urgent, bool sync, CancellationToken cancellationToken)
    {
        var bundle = new Messages.IndividualRecipientMessageBundle { Timestamp = timestamp };
        foreach (ChatDeviceMessage message in messages)
        {
            var type = message.Type switch
            {
                ChatEnvelopeType.DoubleRatchet => Messages.SendMessageType.DoubleRatchet,
                ChatEnvelopeType.PreKey => Messages.SendMessageType.PrekeyMessage,
                ChatEnvelopeType.PlaintextContent => Messages.SendMessageType.PlaintextContent,
                _ => Messages.SendMessageType.UnidentifiedSender,
            };
            bundle.Messages[message.DeviceId.Value] = new Messages.IndividualRecipientMessageBundle.Types.Message
            {
                RegistrationId = message.RegistrationId,
                Payload = ByteString.CopyFrom(message.Content.Span),
                Type = type,
            };
        }

        if (authorization is null)
        {
            IMessage request = sync
                ? new Messages.SendSyncMessageRequest { Urgent = urgent, Messages = bundle }
                : new Messages.SendAuthenticatedSenderMessageRequest
                {
                    Destination = ToGrpcServiceId(destination), Ephemeral = onlineOnly, Urgent = urgent, Messages = bundle,
                };
            var response = await grpc.CallCoreAsync(MessagesRpc + (sync ? "SendSyncMessage" : "SendMessage"), request,
                Messages.SendMessageAuthenticatedSenderResponse.Parser, false, cancellationToken).ConfigureAwait(false);
            if (response.Success is not null)
                return;
            if (response.MismatchedDevices is { } devices)
                throw new ChatDeviceMismatchException([DeviceMismatch(devices)]);
            if (response.ChallengeRequired is { } challenge)
                throw ReadRateLimitChallenge(challenge);
            if (response.DestinationNotFound is not null)
                throw GrpcResponseError(404);
            throw new InvalidDataException("Missing result in the send response.");
        }

        Messages.SendMessageResponse sealedResponse;
        if (authorization.Header is null)
        {
            var story = new Messages.SendStoryMessageRequest
            {
                Destination = ToGrpcServiceId(destination), Urgent = urgent, Messages = bundle,
            };
            sealedResponse = await grpc.CallCoreAsync(AnonymousMessagesRpc + "SendStory", story, Messages.SendMessageResponse.Parser,
                false, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            var request = new Messages.SendSealedSenderMessageRequest
            {
                Destination = ToGrpcServiceId(destination), Ephemeral = onlineOnly, Urgent = urgent, Messages = bundle,
            };
            if (authorization.Header == "group-send-token")
                request.GroupSendToken = ByteString.FromBase64(authorization.Value!);
            else if (ReferenceEquals(authorization, SealedSendAuthorization.Unrestricted))
                request.UnrestrictedAccess = new Empty();
            else
                request.UnidentifiedAccessKey = ByteString.FromBase64(authorization.Value!);

            sealedResponse = await grpc.CallCoreAsync(AnonymousMessagesRpc + "SendSingleRecipientMessage", request,
                Messages.SendMessageResponse.Parser, false, cancellationToken).ConfigureAwait(false);
        }

        if (sealedResponse.Success is not null)
            return;
        if (sealedResponse.MismatchedDevices is { } mismatched)
            throw new ChatDeviceMismatchException([DeviceMismatch(mismatched)]);
        if (sealedResponse.FailedUnidentifiedAuthorization is not null)
            throw GrpcResponseError(401);
        if (sealedResponse.DestinationNotFound is not null)
            throw GrpcResponseError(404);
        throw new InvalidDataException("Missing result in the sealed send response.");
    }

    private static async Task<IReadOnlyList<ServiceId>> SendMultiGrpcAsync(SignalGrpcClient grpc, ReadOnlyMemory<byte> payload,
        ulong timestamp, SealedSendAuthorization authorization, bool onlineOnly, bool urgent, CancellationToken cancellationToken)
    {
        var message = new Messages.MultiRecipientMessage { Timestamp = timestamp, Payload = ByteString.CopyFrom(payload.Span) };
        bool story = authorization.Header is null;
        IMessage request = story
            ? new Messages.SendMultiRecipientStoryRequest { Urgent = urgent, Message = message }
            : new Messages.SendMultiRecipientMessageRequest
            {
                Urgent = urgent, Ephemeral = onlineOnly, Message = message,
                GroupSendToken = ByteString.FromBase64(authorization.Value!),
            };
        var response = await grpc.CallCoreAsync(AnonymousMessagesRpc + (story ? "SendMultiRecipientStory" : "SendMultiRecipientMessage"),
            request, Messages.SendMultiRecipientMessageResponse.Parser, false, cancellationToken).ConfigureAwait(false);
        if (response.Success is { } success)
            return success.UnresolvedRecipients.Select(ParseGrpcServiceId).ToArray();
        if (response.MismatchedDevices is { } devices && devices.MismatchedDevices.Count != 0)
            throw new ChatDeviceMismatchException(devices.MismatchedDevices.Select(DeviceMismatch).ToArray());
        if (response.FailedUnidentifiedAuthorization is not null)
            throw GrpcResponseError(401);
        throw new InvalidDataException("Missing or invalid result in the multi-recipient response.");
    }

    private static ChatResponseException GrpcResponseError(int status) =>
        new(new ChatResponse(status, null, [], null), ChatFailureKind.ServiceSpecific);
}
