// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/EnvelopeResponse.kt,
// SignalServiceMetadata.java, SendMessageResult.java, calls/CallingResponse.java and TurnServerInfo.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto;
using LibSignal.Service.Proto.Serialization;

namespace LibSignal.Service.Messages;

/// <summary>Contains the decoded service envelope and the underlying chat delivery.</summary>
public abstract record EnvelopeResponse
{
    private EnvelopeResponse() { }

    /// <summary>A service envelope successfully decoded from chat.</summary>
    /// <param name="Envelope">The decoded service envelope.</param>
    /// <param name="Delivery">The chat delivery, including its acknowledgement callback and delivery timestamp.</param>
    public sealed record Parsed(Envelope Envelope, ChatIncomingMessage Delivery) : EnvelopeResponse;

    /// <summary>A chat delivery whose envelope could not be decoded.</summary>
    /// <param name="Delivery">The original chat delivery and its acknowledgement callback.</param>
    /// <param name="Error">The protobuf parse error.</param>
    public sealed record Unparseable(ChatIncomingMessage Delivery, InvalidProtocolBufferException Error) : EnvelopeResponse;

    /// <summary>Decodes a received chat envelope while preserving the original delivery handle.</summary>
    public static EnvelopeResponse FromDelivery(ChatIncomingMessage delivery)
    {
        try
        {
            return new Parsed(Envelope.Parser.ParseFrom(delivery.Envelope.Span), delivery);
        }
        catch (InvalidProtocolBufferException error)
        {
            return new Unparseable(delivery, error);
        }
    }
}

/// <summary>Metadata for a decrypted and delivered service message.</summary>
/// <param name="EnvelopeMetadata">The metadata produced by envelope decryption.</param>
/// <param name="Timestamp">The client sent timestamp.</param>
/// <param name="ServerReceivedTimestamp">The server receipt timestamp.</param>
/// <param name="ServerDeliveredTimestamp">The server delivery timestamp.</param>
/// <param name="ServerGuid">The optional server message identifier.</param>
public sealed record SignalServiceMetadata(EnvelopeMetadata EnvelopeMetadata, ulong Timestamp, ulong ServerReceivedTimestamp,
    ulong ServerDeliveredTimestamp, Guid? ServerGuid)
{
    /// <summary>Combines the envelope's timestamps and identifier with decrypted sender metadata.</summary>
    public static SignalServiceMetadata FromEnvelope(Envelope envelope, EnvelopeMetadata metadata, ulong delivered)
    {
        Guid? id = ReadGuid(envelope);
        return new(metadata, envelope.ClientTimestamp, envelope.ServerTimestamp, delivered, id);
    }

    private static Guid? ReadGuid(Envelope envelope)
    {
        if (envelope.HasServerGuidBinary)
            return envelope.ServerGuidBinary.Length == 16 ? new Guid(envelope.ServerGuidBinary.Span, bigEndian: true) : null;
        return Guid.TryParseExact(envelope.ServerGuid, "D", out Guid legacy) ? legacy : null;
    }

    /// <summary>Encodes metadata in the format used by the legacy Android serialization schema.</summary>
    public MetadataProto ToProto()
    {
        var value = new MetadataProto
        {
            Address = new AddressProto { Uuid = ByteString.CopyFrom(EnvelopeMetadata.SourceServiceId.ToBinary()) },
            SenderDevice = EnvelopeMetadata.SourceDeviceId.Value,
            Timestamp = checked((long)Timestamp),
            ServerReceivedTimestamp = checked((long)ServerReceivedTimestamp),
            ServerDeliveredTimestamp = checked((long)ServerDeliveredTimestamp),
            NeedsReceipt = EnvelopeMetadata.SealedSender,
            DestinationUuid = EnvelopeMetadata.DestinationServiceId.ToString()
        };
        if (EnvelopeMetadata.SourceE164 is { } e164) value.Address.E164 = e164;
        if (EnvelopeMetadata.GroupId is { } groupId) value.GroupId = groupId;
        if (ServerGuid is { } guid) value.ServerGuid = guid.ToString("D");
        return value;
    }

    /// <summary>Decodes stored legacy metadata for a known ciphertext type.</summary>
    public static SignalServiceMetadata FromProto(MetadataProto value, CiphertextMessageType type)
    {
        if (value.Address is null || ServiceId.ParseBinary(value.Address.Uuid.Span) is not { } source ||
            ServiceId.Parse(value.DestinationUuid) is not { } destination)
            throw new InvalidDataException("Invalid stored service message addresses.");
        var metadata = new EnvelopeMetadata(source, value.Address.HasE164 ? value.Address.E164 : null,
            new DeviceId(value.SenderDevice), value.NeedsReceipt, value.HasGroupId ? value.GroupId : null, destination, type);
        return new(metadata, checked((ulong)value.Timestamp), checked((ulong)value.ServerReceivedTimestamp),
            checked((ulong)value.ServerDeliveredTimestamp), Guid.TryParseExact(value.ServerGuid, "D", out Guid guid) ? guid : null);
    }
}

/// <summary>Outcome of sending a message to the destination's devices.</summary>
/// <param name="Destination">The destination account or phone number identity.</param>
public abstract record SendMessageResult(ServiceId Destination)
{
    /// <summary>A successful send.</summary>
    /// <param name="Destination">The destination identity.</param>
    /// <param name="Devices">The devices to which the message was sent.</param>
    /// <param name="Unidentified">Whether delivery used sealed sender.</param>
    /// <param name="NeedsSync">Whether to send a linked-device transcript.</param>
    /// <param name="Duration">How long the send took.</param>
    /// <param name="Content">The optional content used to send the message.</param>
    public sealed record Success(ServiceId Destination, IReadOnlyList<DeviceId> Devices, bool Unidentified, bool NeedsSync,
        TimeSpan Duration, Content? Content) : SendMessageResult(Destination);

    /// <summary>A rejected send or a transport failure.</summary>
    /// <param name="Destination">The destination identity.</param>
    /// <param name="Reason">The cause of the failure.</param>
    /// <param name="Error">The transport or protocol error, if available.</param>
    /// <param name="IdentityKey">The conflicting identity key for an untrusted-identity result, if available.</param>
    public sealed record Failure(ServiceId Destination, FailureKind Reason, Exception? Error = null, IdentityKey? IdentityKey = null)
        : SendMessageResult(Destination);

    /// <summary>Classifies a send failure.</summary>
    public enum FailureKind
    {
        /// <summary>Transport failure.</summary>
        Network,
        /// <summary>The destination is no longer registered.</summary>
        Unregistered,
        /// <summary>The destination's identity key needs review.</summary>
        Identity,
        /// <summary>The service requires proof before accepting the message.</summary>
        ProofRequired,
        /// <summary>The service is rate limiting the sender.</summary>
        RateLimited,
        /// <summary>The destination supplied an invalid prekey.</summary>
        InvalidPreKey,
        /// <summary>The caller canceled the send.</summary>
        Canceled,
        /// <summary>The service rejected the recipient's request with an otherwise unmapped status.</summary>
        ServiceRejected
    }
}

/// <summary>A response to an HTTP request made on behalf of the calling subsystem.</summary>
/// <param name="RequestId">The calling subsystem's request identifier.</param>
public abstract record CallingResponse(ulong RequestId)
{
    /// <summary>An HTTP response.</summary>
    /// <param name="RequestId">The original request identifier.</param>
    /// <param name="StatusCode">The HTTP status code.</param>
    /// <param name="Body">The response body.</param>
    public sealed record Success(ulong RequestId, int StatusCode, ByteString Body) : CallingResponse(RequestId);

    /// <summary>A failure while making the HTTP request.</summary>
    /// <param name="RequestId">The original request identifier.</param>
    /// <param name="Exception">The request failure.</param>
    public sealed record Error(ulong RequestId, Exception Exception) : CallingResponse(RequestId);
}

/// <summary>TURN server credentials and endpoints for a Signal call.</summary>
/// <param name="Username">The temporary relay username.</param>
/// <param name="Password">The temporary relay password.</param>
/// <param name="Hostname">The relay hostname.</param>
/// <param name="Urls">Relay endpoints.</param>
/// <param name="UrlsWithIps">Relay endpoints using resolved IP addresses.</param>
/// <param name="Ttl">The credential lifetime in seconds.</param>
public sealed record TurnServerInfo(string? Username, string? Password, string? Hostname, IReadOnlyList<string>? Urls,
    IReadOnlyList<string>? UrlsWithIps, ulong? Ttl);
