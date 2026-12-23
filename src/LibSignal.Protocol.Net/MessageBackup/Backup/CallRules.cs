// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/call.rs (libsignal v0.110.0).

#nullable enable

using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using static LibSignal.MessageBackup.Backup.RecipientRules;
using Kind = LibSignal.MessageBackup.Proto.Recipient.DestinationOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal sealed class CallRules(RecipientRules recipients)
{
    internal static object Individual(IndividualCall input)
    {
        bool outgoing = EnumName(input.Direction) switch
        {
            "OUTGOING" => true,
            "INCOMING" => false,
            _ => throw Error("call direction is UNKNOWN_DIRECTION"),
        };
        string type = EnumName(input.Type) switch
        {
            "AUDIO_CALL" => "Audio",
            "VIDEO_CALL" => "Video",
            _ => throw Error("call type is UNKNOWN_TYPE"),
        };
        string state = EnumName(input.State) switch
        {
            "ACCEPTED" => "Accepted",
            "MISSED" => "Missed",
            "NOT_ACCEPTED" => "NotAccepted",
            "MISSED_NOTIFICATION_PROFILE" => "MissedByNotificationProfile",
            _ => throw Error("call state is UNKNOWN_STATE"),
        };
        return new
        {
            id = input.HasCallId ? input.CallId : (ulong?)null,
            call_type = type,
            state,
            outgoing,
            started_at = Timestamp(input.StartedCallTimestamp, "Call.timestamp"),
            read = input.Read,
        };
    }

    internal object Group(GroupCall input)
    {
        var starter = input.HasStartedCallRecipientId ? CallMember(input.StartedCallRecipientId, starter: true) : null;
        var ringer = input.HasRingerRecipientId ? CallMember(input.RingerRecipientId, starter: false) : null;
        string state = EnumName(input.State) switch
        {
            "GENERIC" => "Generic",
            "JOINED" => "Joined",
            "RINGING" => "Ringing",
            "ACCEPTED" => "Accepted",
            "MISSED" => "Missed",
            "DECLINED" => "Declined",
            "MISSED_NOTIFICATION_PROFILE" => "MissedByNotificationProfile",
            "OUTGOING_RING" => "OutgoingRing",
            _ => throw Error("call state is UNKNOWN_STATE"),
        };
        return new
        {
            id = input.HasCallId ? input.CallId : (ulong?)null,
            state,
            started_call_recipient = starter,
            ringer_recipient = ringer,
            started_at = Timestamp(input.StartedCallTimestamp, "GroupCall.startedCallTimestamp"),
            ended_at = input.HasEndedCallTimestamp ? Timestamp(input.EndedCallTimestamp, "GroupCall.endedCallTimestamp") : (ulong?)null,
            read = input.Read,
        };
    }

    internal object AdHoc(AdHocCall input)
    {
        string prefix = $"ad-hoc call (recipientId {input.RecipientId}, callId {input.CallId}) error: ";
        string id = Id(input.RecipientId);
        var recipient = recipients.Find(input.RecipientId) ?? throw Error(prefix + $"no record for ad-hoc {id}");
        if (recipient.Kind != Kind.CallLink)
            throw Error(prefix + $"ad-hoc recipient {id} is not a call link");
        if (EnumName(input.State) != "GENERIC")
            throw Error(prefix + "call state is UNKNOWN_STATE");
        return new
        {
            id = input.CallId,
            timestamp = WithContext(prefix, () => Timestamp(input.CallTimestamp, "AdHocCall.startedCallTimestamp")),
            recipient = recipient.Comparable,
        };
    }

    private object CallMember(ulong id, bool starter)
    {
        string subject = starter ? "call starter" : "ringer";
        string identifier = Id(id);
        var member = recipients.Find(id) ?? throw Error(starter ? $"{subject} {identifier} not found," : $"no record for ringer {identifier}");
        if (member.Kind == Kind.Contact && member.Aci is null)
            throw Error($"{subject} {identifier} has no ACI");
        if (member.Kind is not (Kind.Contact or Kind.Self or Kind.DeletedContact))
            throw Error($"{subject} {identifier} is a {member.KindName}, not a contact or self");
        return member.Comparable;
    }
}
