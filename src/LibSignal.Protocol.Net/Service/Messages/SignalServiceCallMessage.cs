// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/calls/SignalServiceCallMessage.java,
// OfferMessage.java, AnswerMessage.java, IceUpdateMessage.java, BusyMessage.java, HangupMessage.java and OpaqueMessage.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using Wire = LibSignal.Service.Proto.CallMessage;

namespace LibSignal.Service.Messages;

/// <summary>A call offer.</summary>
/// <param name="Id">The call identifier.</param>
/// <param name="Type">The offered call type.</param>
/// <param name="Opaque">The offer from the calling subsystem.</param>
public sealed record OfferMessage(ulong? Id, Wire.Types.Offer.Types.Type? Type, ByteString? Opaque)
{
    /// <summary>Parses an audio or video offer type from its legacy code.</summary>
    public static Wire.Types.Offer.Types.Type ParseTypeCode(string code) => code switch
    {
        "audio_call" => Wire.Types.Offer.Types.Type.OfferAudioCall,
        "video_call" => Wire.Types.Offer.Types.Type.OfferVideoCall,
        _ => throw new ArgumentException("Unknown call offer code.", nameof(code)),
    };

    /// <summary>Formats the offer type using its legacy code.</summary>
    public static string GetTypeCode(Wire.Types.Offer.Types.Type type) => type switch
    {
        Wire.Types.Offer.Types.Type.OfferAudioCall => "audio_call",
        Wire.Types.Offer.Types.Type.OfferVideoCall => "video_call",
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };

    internal static OfferMessage FromProto(Wire.Types.Offer value) => new(
        value.HasId ? value.Id : null,
        value.HasType ? value.Type : null,
        value.HasOpaque ? value.Opaque : null);

    internal Wire.Types.Offer ToProto()
    {
        var value = new Wire.Types.Offer();
        if (Id is { } id) value.Id = id;
        if (Type is { } type) value.Type = type;
        if (Opaque is not null) value.Opaque = Opaque;
        return value;
    }
}

/// <summary>An answer to a call offer.</summary>
/// <param name="Id">The call identifier.</param>
/// <param name="Opaque">The answer from the calling subsystem.</param>
public sealed record AnswerMessage(ulong? Id, ByteString? Opaque)
{
    internal static AnswerMessage FromProto(Wire.Types.Answer value) => new(
        value.HasId ? value.Id : null,
        value.HasOpaque ? value.Opaque : null);

    internal Wire.Types.Answer ToProto()
    {
        var value = new Wire.Types.Answer();
        if (Id is { } id) value.Id = id;
        if (Opaque is not null) value.Opaque = Opaque;
        return value;
    }
}

/// <summary>An ICE update for a call.</summary>
/// <param name="Id">The call identifier.</param>
/// <param name="Opaque">The ICE data from the calling subsystem.</param>
public sealed record IceUpdateMessage(ulong? Id, ByteString? Opaque)
{
    internal static IceUpdateMessage FromProto(Wire.Types.IceUpdate value) => new(
        value.HasId ? value.Id : null,
        value.HasOpaque ? value.Opaque : null);

    internal Wire.Types.IceUpdate ToProto()
    {
        var value = new Wire.Types.IceUpdate();
        if (Id is { } id) value.Id = id;
        if (Opaque is not null) value.Opaque = Opaque;
        return value;
    }
}

/// <summary>A call busy notification.</summary>
/// <param name="Id">The call identifier.</param>
public sealed record BusyMessage(ulong? Id)
{
    internal static BusyMessage FromProto(Wire.Types.Busy value) => new(
        value.HasId ? value.Id : null);

    internal Wire.Types.Busy ToProto()
    {
        var value = new Wire.Types.Busy();
        if (Id is { } id) value.Id = id;
        return value;
    }
}

/// <summary>A call hangup notification.</summary>
/// <param name="Id">The call identifier.</param>
/// <param name="Type">The reason for the hangup.</param>
/// <param name="DeviceId">The device that hung up.</param>
public sealed record HangupMessage(ulong? Id, Wire.Types.Hangup.Types.Type? Type, uint? DeviceId)
{
    /// <summary>Parses a hangup reason from its legacy code.</summary>
    public static Wire.Types.Hangup.Types.Type ParseTypeCode(string code) => code switch
    {
        "normal" => Wire.Types.Hangup.Types.Type.HangupNormal,
        "accepted" => Wire.Types.Hangup.Types.Type.HangupAccepted,
        "declined" => Wire.Types.Hangup.Types.Type.HangupDeclined,
        "busy" => Wire.Types.Hangup.Types.Type.HangupBusy,
        "need_permission" => Wire.Types.Hangup.Types.Type.HangupNeedPermission,
        _ => throw new ArgumentException("Unknown call hangup code.", nameof(code)),
    };

    /// <summary>Formats the hangup reason using its legacy code.</summary>
    public static string GetTypeCode(Wire.Types.Hangup.Types.Type type) => type switch
    {
        Wire.Types.Hangup.Types.Type.HangupNormal => "normal",
        Wire.Types.Hangup.Types.Type.HangupAccepted => "accepted",
        Wire.Types.Hangup.Types.Type.HangupDeclined => "declined",
        Wire.Types.Hangup.Types.Type.HangupBusy => "busy",
        Wire.Types.Hangup.Types.Type.HangupNeedPermission => "need_permission",
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };

    internal static HangupMessage FromProto(Wire.Types.Hangup value) => new(
        value.HasId ? value.Id : null,
        value.HasType ? value.Type : null,
        value.HasDeviceId ? value.DeviceId : null);

    internal Wire.Types.Hangup ToProto()
    {
        var value = new Wire.Types.Hangup();
        if (Id is { } id) value.Id = id;
        if (Type is { } type) value.Type = type;
        if (DeviceId is { } deviceId) value.DeviceId = deviceId;
        return value;
    }
}

/// <summary>An opaque message for the calling subsystem.</summary>
/// <param name="Data">The data from the calling subsystem.</param>
/// <param name="Urgency">The delivery urgency.</param>
public sealed record OpaqueMessage(ByteString? Data, Wire.Types.Opaque.Types.Urgency? Urgency)
{
    internal static OpaqueMessage FromProto(Wire.Types.Opaque value) => new(
        value.HasData ? value.Data : null,
        value.HasUrgency ? value.Urgency : null);

    internal Wire.Types.Opaque ToProto()
    {
        var value = new Wire.Types.Opaque();
        if (Data is not null) value.Data = Data;
        if (Urgency is { } urgency) value.Urgency = urgency;
        return value;
    }
}

/// <summary>A message carrying call signaling and optional delivery metadata.</summary>
public sealed record SignalServiceCallMessage
{
    /// <summary>The call offer.</summary>
    public OfferMessage? Offer { get; init; }

    /// <summary>The call answer.</summary>
    public AnswerMessage? Answer { get; init; }

    /// <summary>The ICE updates for the call.</summary>
    public IReadOnlyList<IceUpdateMessage> IceUpdates { get; init; } = [];

    /// <summary>The hangup notification.</summary>
    public HangupMessage? Hangup { get; init; }

    /// <summary>The call busy notification.</summary>
    public BusyMessage? Busy { get; init; }

    /// <summary>The opaque calling subsystem payload.</summary>
    public OpaqueMessage? Opaque { get; init; }

    /// <summary>The intended device, if the message targets a single device.</summary>
    public uint? DestinationDeviceId { get; init; }

    /// <summary>The group identifier used when sending an opaque group call message.</summary>
    public ByteString? GroupId { get; init; }

    /// <summary>The timestamp associated with an outgoing group call message.</summary>
    public ulong? Timestamp { get; init; }

    /// <summary>Whether the calling payload requests immediate delivery.</summary>
    public bool IsUrgent => Offer is not null || Hangup is not null ||
        Opaque?.Urgency == Wire.Types.Opaque.Types.Urgency.HandleImmediately;

    /// <summary>Reads call signaling, applying the Android receive order for conflicting fields.</summary>
    public static SignalServiceCallMessage FromProto(Wire value)
    {
        var result = new SignalServiceCallMessage { DestinationDeviceId = value.HasDestinationDeviceId ? value.DestinationDeviceId : null };
        if (value.Offer is not null)
            return result with { Offer = OfferMessage.FromProto(value.Offer) };
        if (value.Answer is not null)
            return result with { Answer = AnswerMessage.FromProto(value.Answer) };
        if (value.IceUpdate.Count != 0)
            return result with { IceUpdates = value.IceUpdate.Select(IceUpdateMessage.FromProto).ToArray() };
        if (value.Hangup is not null)
            return result with { Hangup = HangupMessage.FromProto(value.Hangup) };
        if (value.Busy is not null)
            return result with { Busy = BusyMessage.FromProto(value.Busy) };
        return value.Opaque is null ? result : result with { Opaque = OpaqueMessage.FromProto(value.Opaque) };
    }

    /// <summary>Encodes the call signaling carried inside the message.</summary>
    public Wire ToProto()
    {
        var value = new Wire();
        if (DestinationDeviceId is { } deviceId)
            value.DestinationDeviceId = deviceId;
        if (Offer is not null)
            value.Offer = Offer.ToProto();
        else if (Answer is not null)
            value.Answer = Answer.ToProto();
        else if (IceUpdates.Count > 0)
            value.IceUpdate.Add(IceUpdates.Select(update => update.ToProto()));
        else if (Hangup is not null)
            value.Hangup = Hangup.ToProto();
        else if (Busy is not null)
            value.Busy = Busy.ToProto();
        else if (Opaque is not null)
            value.Opaque = Opaque.ToProto();
        return value;
    }
}
