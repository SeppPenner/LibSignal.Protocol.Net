// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/SignalServiceStoryMessage.java,
// SignalServiceTextAttachment.java, SignalServiceEditMessage.kt, SignalServiceTypingMessage.java,
// SignalServiceReceiptMessage.java and SignalServiceMessageLimits.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Google.Protobuf;
using LibSignal.Service.Proto;

namespace LibSignal.Service.Messages;

/// <summary>Signal's wire limits for inline text and sender-provided audio metadata.</summary>
public static class SignalServiceMessageLimits
{
    /// <summary>The maximum UTF-8 byte length of an inline message body.</summary>
    public const int MaxInlineBodySizeBytes = 2048;

    /// <summary>The maximum number of waveform bars.</summary>
    public const int MaxAudioWaveformBarCount = 100;

    /// <summary>The maximum duration of a sender-provided audio attachment, in seconds.</summary>
    public const float MaxAudioDurationSeconds = 24 * 60 * 60;
}

/// <summary>An edit to a data message sent previously.</summary>
/// <param name="TargetSentTimestamp">The timestamp of the message being edited.</param>
/// <param name="DataMessage">The edited data message.</param>
public sealed record SignalServiceEditMessage(ulong TargetSentTimestamp, SignalServiceDataMessage DataMessage)
{
    /// <summary>Decodes a wire edit message with its target timestamp and message payload.</summary>
    public static SignalServiceEditMessage FromProto(EditMessage value)
    {
        if (!value.HasTargetSentTimestamp || value.DataMessage is null)
            throw new InvalidDataException("Edit requires a timestamp and data message.");
        return new(value.TargetSentTimestamp, SignalServiceDataMessage.FromProto(value.DataMessage));
    }

    /// <summary>Encodes this edit with its new data message.</summary>
    public EditMessage ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null) =>
        new() { TargetSentTimestamp = TargetSentTimestamp, DataMessage = DataMessage.ToProto(resolve) };
}

/// <summary>A group or direct typing notification.</summary>
/// <param name="Action">Whether typing started or stopped.</param>
/// <param name="Timestamp">The sent timestamp.</param>
/// <param name="GroupId">The optional group identifier.</param>
public sealed record SignalServiceTypingMessage(TypingMessage.Types.Action? Action, ulong Timestamp, ByteString? GroupId = null)
{
    /// <summary>Decodes a typing message.</summary>
    public static SignalServiceTypingMessage FromProto(TypingMessage value)
    {
        if (!value.HasTimestamp)
            throw new InvalidDataException("Typing message requires a timestamp.");
        return new(value.HasAction ? value.Action : null, value.Timestamp, value.HasGroupId ? value.GroupId : null);
    }

    /// <summary>Encodes a typing message.</summary>
    public TypingMessage ToProto()
    {
        var value = new TypingMessage { Timestamp = Timestamp };
        if (Action is { } action) value.Action = action;
        if (GroupId is not null) value.GroupId = GroupId;
        return value;
    }
}

/// <summary>A receipt acknowledging delivery, reading or viewing of messages.</summary>
/// <param name="Type">The receipt type.</param>
/// <param name="Timestamps">The acknowledged sent timestamps.</param>
/// <param name="When">The time associated with the outer envelope.</param>
public sealed record SignalServiceReceiptMessage(ReceiptMessage.Types.Type? Type, IReadOnlyList<ulong> Timestamps, ulong When)
{
    /// <summary>Decodes receipt metadata with the supplied envelope timestamp.</summary>
    public static SignalServiceReceiptMessage FromProto(ReceiptMessage value, ulong when) =>
        new(value.HasType ? value.Type : null, value.Timestamp.ToArray(), when);

    /// <summary>Encodes the receipt fields carried in the message body.</summary>
    public ReceiptMessage ToProto()
    {
        var value = new ReceiptMessage();
        if (Type is { } type) value.Type = type;
        value.Timestamp.Add(Timestamps);
        return value;
    }
}

/// <summary>A color gradient used as the background for a text attachment.</summary>
/// <param name="Angle">The optional gradient angle.</param>
/// <param name="Colors">The ordered gradient stops.</param>
/// <param name="Positions">The stop positions from zero to one.</param>
/// <param name="StartColor">The optional legacy start color.</param>
/// <param name="EndColor">The optional legacy end color.</param>
public sealed record SignalServiceTextGradient(uint? Angle, IReadOnlyList<uint> Colors, IReadOnlyList<float> Positions,
    uint? StartColor = null, uint? EndColor = null)
{
    internal static SignalServiceTextGradient FromProto(TextAttachment.Types.Gradient gradient) =>
        new(gradient.HasAngle ? gradient.Angle : null, gradient.Colors.ToArray(), gradient.Positions.ToArray(),
            gradient.HasStartColor ? gradient.StartColor : null, gradient.HasEndColor ? gradient.EndColor : null);

    internal TextAttachment.Types.Gradient ToProto()
    {
        var value = new TextAttachment.Types.Gradient();
        if (Angle is { } angle) value.Angle = angle;
        if (StartColor is { } start) value.StartColor = start;
        if (EndColor is { } end) value.EndColor = end;
        value.Colors.Add(Colors);
        value.Positions.Add(Positions);
        return value;
    }
}

/// <summary>A styled text attachment for a story.</summary>
public sealed record SignalServiceTextAttachment
{
    /// <summary>The text displayed in the attachment.</summary>
    public string? Text { get; init; }

    /// <summary>The font style.</summary>
    public TextAttachment.Types.Style? Style { get; init; }

    /// <summary>The text color.</summary>
    public uint? TextForegroundColor { get; init; }

    /// <summary>The background color directly behind the text.</summary>
    public uint? TextBackgroundColor { get; init; }

    /// <summary>The background color for the full attachment.</summary>
    public uint? BackgroundColor { get; init; }

    /// <summary>The alternative gradient background for the full attachment.</summary>
    public SignalServiceTextGradient? BackgroundGradient { get; init; }

    /// <summary>The optional preview linked from the text.</summary>
    public SignalServicePreview? Preview { get; init; }

    /// <summary>Decodes styled text and its selected background.</summary>
    public static SignalServiceTextAttachment FromProto(TextAttachment value) => new()
    {
        Text = value.HasText ? value.Text : null,
        Style = value.HasTextStyle ? value.TextStyle : null,
        TextForegroundColor = value.HasTextForegroundColor ? value.TextForegroundColor : null,
        TextBackgroundColor = value.HasTextBackgroundColor ? value.TextBackgroundColor : null,
        BackgroundColor = value.HasColor ? value.Color : null,
        BackgroundGradient = value.Gradient is null ? null : SignalServiceTextGradient.FromProto(value.Gradient),
        Preview = value.Preview is null ? null : SignalServicePreview.FromProto(value.Preview)
    };

    /// <summary>Encodes styled text, resolving a local preview if supplied.</summary>
    public TextAttachment ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        if (BackgroundColor.HasValue && BackgroundGradient is not null)
            throw new InvalidOperationException("The text attachment requires a single background variant.");
        var value = new TextAttachment { Preview = Preview?.ToProto(resolve) };
        if (Text is not null) value.Text = Text;
        if (Style is { } style) value.TextStyle = style;
        if (TextForegroundColor is { } foreground) value.TextForegroundColor = foreground;
        if (TextBackgroundColor is { } textBackground) value.TextBackgroundColor = textBackground;
        if (BackgroundColor is { } background) value.Color = background;
        if (BackgroundGradient is not null) value.Gradient = BackgroundGradient.ToProto();
        return value;
    }
}

/// <summary>A Signal story with a file or styled-text attachment.</summary>
public sealed record SignalServiceStoryMessage
{
    /// <summary>The author's optional profile key.</summary>
    public ByteString? ProfileKey { get; init; }

    /// <summary>The optional group context.</summary>
    public SignalServiceGroupV2? GroupContext { get; init; }

    /// <summary>The local or uploaded story attachment.</summary>
    public SignalServiceAttachment? FileAttachment { get; init; }

    /// <summary>The alternative styled-text story attachment.</summary>
    public SignalServiceTextAttachment? TextAttachment { get; init; }

    /// <summary>Whether the recipient is allowed to reply.</summary>
    public bool? AllowsReplies { get; init; }

    /// <summary>Mention and styling ranges in the story text.</summary>
    public IReadOnlyList<BodyRange> BodyRanges { get; init; } = [];

    /// <summary>Decodes the group context and selected attachment from the story.</summary>
    public static SignalServiceStoryMessage FromProto(StoryMessage value) => new()
    {
        ProfileKey = value.HasProfileKey ? value.ProfileKey : null,
        GroupContext = value.Group is null ? null : SignalServiceGroupV2.FromProto(value.Group),
        FileAttachment = MessageConversions.ParseAttachment(value.FileAttachment),
        TextAttachment = value.TextAttachment is null ? null : SignalServiceTextAttachment.FromProto(value.TextAttachment),
        AllowsReplies = value.HasAllowsReplies ? value.AllowsReplies : null,
        BodyRanges = value.BodyRanges.Select(range => range.Clone()).ToArray()
    };

    /// <summary>Encodes this story, resolving a local attachment or preview if supplied.</summary>
    public StoryMessage ToProto(Func<SignalServiceAttachmentStream, SignalServiceAttachmentPointer>? resolve = null)
    {
        if (FileAttachment is not null && TextAttachment is not null)
            throw new InvalidOperationException("The story requires a single attachment variant.");
        var value = new StoryMessage { Group = GroupContext?.ToProto() };
        if (ProfileKey is not null) value.ProfileKey = ProfileKey;
        if (FileAttachment is not null) value.FileAttachment = MessageConversions.EncodeAttachment(FileAttachment, resolve);
        if (TextAttachment is not null) value.TextAttachment = TextAttachment.ToProto(resolve);
        if (AllowsReplies is { } allowsReplies) value.AllowsReplies = allowsReplies;
        value.BodyRanges.Add(BodyRanges.Select(range => range.Clone()));
        return value;
    }
}
