// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/update_message.rs and rust/message-backup/src/backup/chat/pinned.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using static LibSignal.MessageBackup.Backup.RecipientRules;
using Kind = LibSignal.MessageBackup.Proto.Recipient.DestinationOneofCase;
using Update = LibSignal.MessageBackup.Proto.ChatUpdateMessage.UpdateOneofCase;

namespace LibSignal.MessageBackup.Backup;

internal sealed class UpdateRules(RecipientRules recipients)
{
    private readonly CallRules calls = new(recipients);

    internal object Parse(ChatUpdateMessage input)
    {
        object comparable = input.UpdateCase switch
        {
            Update.SimpleUpdate => new { Simple = SimpleType(input) },
            Update.GroupChange => new { GroupChange = GroupUpdateRules.Change(input.GroupChange) },
            Update.ExpirationTimerChange => new { ExpirationTimerChange = new { expires_in = input.ExpirationTimerChange.ExpiresInMs } },
            Update.ProfileChange => new { ProfileChange = Profile(input.ProfileChange) },
            Update.ThreadMerge => new { ThreadMerge = new { previous_e164 = E164(input.ThreadMerge.PreviousE164) } },
            Update.SessionSwitchover => new { SessionSwitchover = new { e164 = E164(input.SessionSwitchover.E164) } },
            Update.IndividualCall => new { IndividualCall = WithContext("call error: ", () => CallRules.Individual(input.IndividualCall)) },
            Update.GroupCall => new { GroupCall = WithContext("call error: ", () => calls.Group(input.GroupCall)) },
            Update.LearnedProfileChange => new { LearnedProfileUpdate = Learned(input.LearnedProfileChange) },
            Update.PollTerminate => new { PollTerminate = WithContext("invalid poll ", () => PollRules.Terminate(input.PollTerminate)) },
            Update.PinMessage => new { PinMessage = WithContext("invalid pin message ", () => PinMessage(input.PinMessage)) },
            Update.None => throw Error($"ChatUpdateMessage.update is a oneof but is empty with {UnknownFieldsDescription(input)}"),
            _ => throw Error($"unrecognized chat update {(int)input.UpdateCase}"),
        };
        return new { Update = comparable };
    }

    internal static void Author(ChatUpdateMessage update, Entry author)
    {
        bool self = author.Kind == Kind.Self;
        bool release = author.Kind == Kind.ReleaseNotes;
        bool sender = self || author.Kind == Kind.Contact && (author.Aci is not null || author.E164.HasValue);
        bool aci = self || author.Kind == Kind.Contact && author.Aci is not null;
        string? error = update.UpdateCase switch
        {
            Update.SimpleUpdate => SimpleAuthor(SimpleType(update), self, release, sender, aci),
            Update.GroupChange when !sender => "group update not from contact or Self",
            Update.ExpirationTimerChange when !sender => "expiration timer change not from contact or Self",
            Update.ProfileChange when !sender => "profile change not from contact",
            Update.ThreadMerge when !aci => "thread merge not from ACI contact or Self",
            Update.SessionSwitchover when release => "session switchover from release notes",
            Update.IndividualCall or Update.GroupCall when !sender => "call not from contact or self",
            Update.LearnedProfileChange when !sender => "learned profile update not from contact",
            Update.PinMessage when !sender => "pin message not from contact or self",
            Update.PollTerminate when !sender => "poll terminate not from contact or self",
            _ => null,
        };
        if (error is not null)
            throw Error(error);
    }

    internal static void Destination(ChatUpdateMessage update, Entry chat)
    {
        bool individual = chat.Kind is Kind.Self or Kind.Contact;
        bool release = chat.Kind == Kind.ReleaseNotes;
        bool aci = chat.Kind == Kind.Contact && chat.Aci is not null;
        string? error = update.UpdateCase switch
        {
            Update.SimpleUpdate => SimpleDestination(SimpleType(update), individual, release),
            Update.GroupChange when chat.Kind != Kind.Group => "group update not in group thread",
            Update.ExpirationTimerChange when !individual => "expiration timer change not in contact thread",
            Update.ProfileChange or Update.LearnedProfileChange when release => "unexpected update message in Release Notes",
            Update.ThreadMerge when !aci => "thread merge not in contact thread",
            Update.SessionSwitchover when !aci => "session switchover not in contact thread",
            Update.IndividualCall when !individual => "individual call not in contact thread",
            Update.GroupCall when chat.Kind != Kind.Group => "group call not in group thread",
            Update.PinMessage when release => "pin message sent to release notes",
            Update.PollTerminate when release => $"unexpected poll terminate destination {chat.KindName}",
            _ => null,
        };
        if (error is not null)
            throw Error(error);
    }

    internal static object PinDetails(ChatItem.Types.PinDetails input)
    {
        ulong pinned = Timestamp(input.PinnedAtTimestamp, "PinDetails.pinAtTimestamp");
        object expires;
        switch (input.PinExpiryCase)
        {
            case ChatItem.Types.PinDetails.PinExpiryOneofCase.PinExpiresAtTimestamp:
                ulong at = Timestamp(input.PinExpiresAtTimestamp, "PinDetails.pinExpiry.pinExpiresAtTimestamp");
                if (at < pinned)
                    throw Error("pin message expires before it is pinned");
                expires = new { At = at };
                break;
            case ChatItem.Types.PinDetails.PinExpiryOneofCase.PinNeverExpires when input.PinNeverExpires:
                expires = "Never";
                break;
            default:
                throw Error("pin expiration is not set");
        }
        return new { pinned_at = pinned, expires, _limit_construction_to_module = (object?)null };
    }

    private object PinMessage(PinMessageUpdate input)
    {
        var author = recipients.Find(input.AuthorId) ?? throw Error("author id is not present");
        if (author.Kind is not (Kind.Self or Kind.Contact))
            throw Error("author id is not self nor an existing contact");
        return new
        {
            target_sent_timestamp = Timestamp(input.TargetSentTimestamp, "PinMessageUpdate.targetSentTimestamp"),
            author = author.Comparable,
            _limit_construction_to_module = (object?)null,
        };
    }

    private static string SimpleType(ChatUpdateMessage input)
    {
        var type = input.SimpleUpdate.Type;
        return (int)type != 0 && Enum.IsDefined(type) ? type.ToString() : throw Error("chat update type is UNKNOWN");
    }

    private static string? SimpleAuthor(string type, bool self, bool release, bool sender, bool aci) => type switch
    {
        "JoinedSignal" or "EndSession" or "ChatSessionRefresh" or "IdentityUpdate" when release => $"chat update not from ACI: {type}",
        "IdentityDefault" or "IdentityVerified" or "ChangeNumber" or "BadDecrypt" or "UnsupportedProtocolMessage" when !sender =>
            $"chat update not from contact: {type}",
        "PaymentActivationRequest" or "PaymentsActivated" when !aci => $"chat update not from ACI: {type}",
        "ReportedSpam" or "Blocked" or "Unblocked" or "MessageRequestAccepted" when !self => $"chat update not from Self: {type}",
        "ReleaseChannelDonationRequest" when !release => "donation request not from Release Notes recipient",
        _ => null,
    };

    private static string? SimpleDestination(string type, bool individual, bool release) => type switch
    {
        "JoinedSignal" or "EndSession" or "ChatSessionRefresh" or "PaymentActivationRequest" or "PaymentsActivated" when !individual =>
            $"chat update not in contact thread: {type}",
        "ReleaseChannelDonationRequest" when !release => "donation request outside of Release Notes chat",
        "IdentityDefault" or "IdentityVerified" or "IdentityUpdate" or "ChangeNumber" or "BadDecrypt" or
            "UnsupportedProtocolMessage" or "ReportedSpam" or "MessageRequestAccepted" when release =>
            "unexpected update message in Release Notes",
        _ => null,
    };

    private static object Profile(ProfileChangeChatUpdate input) =>
        input.PreviousName.Length == 0 || input.NewName.Length == 0
            ? throw Error("profile change update must have both a previousName and a newName")
            : new { previous = input.PreviousName, @new = input.NewName };

    private static ulong E164(ulong value) => value != 0 ? value : throw Error("invalid e164");

    private static object Learned(LearnedProfileChatUpdate input)
    {
        var field = LearnedProfileChatUpdate.Descriptor.Oneofs[0].Accessor.GetCaseFieldDescriptor(input)
            ?? throw Error("learned profile chat update has no e164 or name");
        return new Dictionary<string, object> { [input.PreviousNameCase.ToString()] = new[] { field.Accessor.GetValue(input) } };
    }
}
