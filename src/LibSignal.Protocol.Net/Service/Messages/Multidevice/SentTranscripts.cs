// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/service/SentTranscripts.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto;
using Sent = LibSignal.Service.Proto.SyncMessage.Types.Sent;

namespace LibSignal.Service.Messages.Multidevice;

/// <summary>Builds linked-device transcripts for the Android message service.</summary>
public static class SentTranscripts
{
    /// <summary>Builds a transcript from the delivered results and optional recipient identity keys.</summary>
    public static Sent ForMessage(Content content, ulong timestamp, IEnumerable<SendMessageResult> outcomes,
        ServiceId? destination, bool recipientUpdate, Func<Pni, IdentityKey?>? pniIdentityKey = null,
        IEnumerable<Sent.Types.StoryMessageRecipient>? storyRecipients = null, TimeProvider? timeProvider = null)
    {
        var sent = Build(content, timestamp, destination, recipientUpdate,
            () => checked((ulong)(timeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeMilliseconds()));
        foreach (var delivery in outcomes.OfType<SendMessageResult.Success>())
        {
            var key = delivery.Destination.AsPni() is { } pni ? pniIdentityKey?.Invoke(pni) : null;
            sent.UnidentifiedStatus.Add(new TranscriptDeliveryStatus(delivery.Destination, delivery.Unidentified,
                key is null ? null : ByteString.CopyFrom(key.Serialize())).ToProto());
        }
        AddStoryRecipients(sent, storyRecipients);
        return sent;
    }

    /// <summary>Builds a story transcript or a manifest-only recipient update.</summary>
    public static Sent ForStory(StoryMessage? story, ulong timestamp, Aci localAccount,
        IEnumerable<Sent.Types.StoryMessageRecipient> manifest, bool recipientUpdate = false)
    {
        var sent = Build(new Content { StoryMessage = story }, timestamp, localAccount.ToServiceId(), recipientUpdate, () => 0);
        sent.UnidentifiedStatus.Add(new TranscriptDeliveryStatus(localAccount.ToServiceId(), false, null).ToProto());
        AddStoryRecipients(sent, manifest);
        return sent;
    }

    internal static Sent Build(Content content, ulong timestamp, ServiceId? destination, bool recipientUpdate, Func<ulong> now)
    {
        var sent = new Sent
        {
            Timestamp = timestamp,
            Message = content.DataMessage?.Clone(),
            EditMessage = content.EditMessage?.Clone(),
            StoryMessage = content.StoryMessage?.Clone(),
            IsRecipientUpdate = recipientUpdate
        };
        if (destination is { } id)
            sent.DestinationServiceIdBinary = ByteString.CopyFrom(id.ToBinary());
        if (sent.Message is { } data)
        {
            if (data.IsViewOnce)
                data.Attachments.Clear();
            if (data.ExpireTimer > 0)
                sent.ExpirationStartTimestamp = now();
        }
        return sent;
    }

    internal static void AddStoryRecipients(Sent sent, IEnumerable<Sent.Types.StoryMessageRecipient>? manifest)
    {
        if (manifest is not null)
            sent.StoryMessageRecipients.Add(manifest.Distinct().Select(recipient => recipient.Clone()));
    }
}
