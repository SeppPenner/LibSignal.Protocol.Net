// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/scramble.rs and rust/message-backup/src/scramble/randomize.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using LibSignal.Core;
using LibSignal.MessageBackup.Proto;
using LibSignal.ZkGroup;
using Transaction = LibSignal.MessageBackup.Proto.PaymentNotification.Types.TransactionDetails.Types.Transaction;

namespace LibSignal.MessageBackup;

/// <summary>Replaces identifying fields with deterministic fixture data while preserving backup structure.</summary>
/// <remarks>Scrambled backups retain timestamps and other information that can identify their source.</remarks>
public sealed class BackupScrambler
{
    private const string ReplacementEmoji = "❌";
    private const string ReplacementUrl = "https://signal.org";
    private const string ReplacementBody = """
        https://signal.org: Why use Signal?
        Explore below to see why Signal is a simple, powerful, and secure messenger

        ## Share Without Insecurity
        State-of-the-art end-to-end encryption (powered by the open source Signal Protocol) keeps your conversations secure. We can't read your messages or listen to your calls, and no one else can either. Privacy isn't an optional mode - it's just the way that Signal works. Every message, every call, every time.

        ## Say Anything
        Share text, voice messages, photos, videos, GIFs and files for free. Signal uses your phone's data connection so you can avoid SMS and MMS fees.

        ## Speak Freely
        Make crystal-clear voice and video calls to people who live across town, or across the ocean, with no long-distance charges.

        ## Make Privacy Stick
        Add a new layer of expression to your conversations with encrypted stickers. You can also create and share your own sticker packs.

        ## Get Together with Groups
        Group chats make it easy to stay connected to your family, friends, and coworkers.

        ## No ads. No trackers. No kidding.
        There are no ads, no affiliate marketers, and no creepy tracking in Signal. So focus on sharing the moments that matter with the people who matter to you.

        ## Free for Everyone
        Signal is an independent nonprofit. We're not tied to any major tech companies, and we can never be acquired by one either. Development is supported by grants and donations from people like you.
        """;

    private readonly ScrambleRandom random = new();
    private readonly Dictionary<ulong, ulong> phones = new();
    private readonly Dictionary<ByteString, ByteString> uuids = new();
    private ulong usernames;

    /// <summary>Creates a deterministic scrambler. Use the same instance for all records of one backup.</summary>
    public BackupScrambler()
    {
    }

    /// <summary>Copies and scrambles a backup header or frame.</summary>
    /// <typeparam name="T">The type of the backup header or frame.</typeparam>
    /// <param name="message">The message to copy and scramble.</param>
    public T Scramble<T>(T message) where T : IMessage<T>
    {
        ArgumentNullException.ThrowIfNull(message);
        var result = message.Clone();
        Walk(result);
        return result;
    }

    private void Walk(IMessage message)
    {
        switch (message)
        {
            case BackupInfo:
                Fields(message, "mediaRootBackupKey", "debugInfo");
                break;
            case AccountData account:
                Account(account);
                break;
            case AccountData.Types.UsernameLink link:
                link.Entropy = RandomBytes(link.Entropy);
                link.ServerId = ServiceId(link.ServerId);
                break;
            case AccountData.Types.SubscriberData:
                Fields(message, "subscriberId");
                break;
            case AccountData.Types.IAPSubscriberData:
                Fields(message, "subscriberId", "purchaseToken", "originalTransactionId");
                break;
            case AccountData.Types.AccountSettings:
                Fields(message, "defaultChatStyle");
                break;
            case Contact contact:
                ContactFields(contact);
                break;
            case Contact.Types.Name or ContactAttachment.Types.SignalNickname:
                Fields(message, "given", "family");
                break;
            case Group:
                Fields(message, "masterKey", "snapshot");
                break;
            case Group.Types.GroupSnapshot snapshot:
                Fields(message, "title", "description");
                if (snapshot.AvatarUrl.Length != 0)
                    snapshot.AvatarUrl = "https://cdn.signal.org/groupAvatarUrl";
                Fields(message, "members", "membersPendingProfileKey", "membersPendingAdminApproval", "inviteLinkPassword", "membersBanned");
                break;
            case Group.Types.GroupAttributeBlob:
                Fields(message, "title", "avatar", "descriptionText");
                break;
            case Group.Types.Member member:
                member.UserId = ServiceId(member.UserId);
                if (member.LabelEmoji.Length != 0)
                    member.LabelEmoji = ReplacementEmoji;
                Fields(message, "labelString");
                break;
            case Group.Types.MemberPendingProfileKey pending:
                Fields(message, "member");
                pending.AddedByUserId = ServiceId(pending.AddedByUserId);
                break;
            case Group.Types.MemberPendingAdminApproval pending:
                pending.UserId = ServiceId(pending.UserId);
                break;
            case Group.Types.MemberBanned banned:
                banned.UserId = ServiceId(banned.UserId);
                break;
            case DistributionListItem distribution:
                bool myStory = distribution.DistributionId.Span.SequenceEqual(new byte[16]);
                if (!myStory)
                {
                    distribution.DistributionId = ServiceId(distribution.DistributionId);
                    if (distribution.DistributionList is { } list)
                        list.Name = random.Text(list.Name);
                }
                break;
            case CallLink:
                Fields(message, "rootKey", "adminKey", "name");
                break;
            case FilePointer pointer:
                if (pointer.HasContentType)
                    pointer.ContentType = ContentType(pointer.ContentType);
                Fields(message, "incrementalMac", "fileName", "caption", "blurHash", "audioWaveform", "locatorInfo");
                break;
            case FilePointer.Types.LocatorInfo:
                Fields(message, "localKey", "key", "encryptedDigest", "plaintextHash", "transitCdnKey");
                break;
            case StandardMessage:
                Fields(message, "quote", "text", "attachments", "linkPreview", "longText", "reactions");
                break;
            case Text text:
                text.Body = Body(text);
                Fields(message, "bodyRanges");
                break;
            case BodyRange range when range.HasMentionAci:
                range.MentionAci = ServiceId(range.MentionAci);
                break;
            case Quote.Types.QuotedAttachment quoted:
                if (quoted.HasContentType)
                    quoted.ContentType = ContentType(quoted.ContentType);
                Fields(message, "fileName", "thumbnail");
                break;
            case MessageAttachment attachment:
                Fields(message, "pointer");
                if (attachment.HasClientUuid)
                    attachment.ClientUuid = ServiceId(attachment.ClientUuid);
                break;
            case LinkPreview preview:
                preview.Url = ReplacementUrl;
                Fields(message, "title", "image", "description");
                break;
            case Reaction reaction:
                reaction.Emoji = ReplacementEmoji;
                break;
            case ContactAttachment contact:
                Fields(message, "name", "number", "email", "address", "avatar", "organization");
                contact.Aci = ServiceId(contact.Aci);
                Fields(message, "nickname", "note");
                break;
            case ContactAttachment.Types.Name:
                Fields(message, "givenName", "familyName", "prefix", "suffix", "middleName", "nickname");
                break;
            case ContactAttachment.Types.Phone or ContactAttachment.Types.Email:
                Fields(message, "value", "label");
                break;
            case ContactAttachment.Types.PostalAddress:
                Fields(message, "label", "street", "pobox", "neighborhood", "city", "region", "postcode", "country");
                break;
            case Sticker sticker:
                Fields(message, "packId", "packKey");
                if (sticker.HasEmoji)
                    sticker.Emoji = ReplacementEmoji;
                Fields(message, "data");
                break;
            case ProfileChangeChatUpdate:
                Fields(message, "previousName", "newName");
                break;
            case ThreadMergeChatUpdate merge:
                merge.PreviousE164 = Phone(merge.PreviousE164);
                break;
            case SessionSwitchoverChatUpdate switchover:
                switchover.E164 = Phone(switchover.E164);
                break;
            case LearnedProfileChatUpdate learned:
                if (learned.HasE164)
                    learned.E164 = Phone(learned.E164);
                if (learned.HasUsername)
                    learned.Username = NextUsername();
                Fields(message, "sharedName");
                break;
            case PaymentNotification payment:
                if (payment.HasAmountMob)
                    payment.AmountMob = "1.0";
                if (payment.HasFeeMob)
                    payment.FeeMob = "0.1";
                Fields(message, "note", "transactionDetails");
                break;
            case Transaction:
                Fields(message, "mobileCoinIdentification", "blockIndex", "transaction", "receipt");
                break;
            case PaymentNotification.Types.TransactionDetails.Types.MobileCoinTxoIdentification:
                Fields(message, "publicKey", "keyImages");
                break;
            case GiftBadge gift:
                Badge(gift);
                break;
            case DirectStoryReplyMessage story:
                Fields(message, "reactions", "textReply");
                if (story.HasEmoji)
                    story.Emoji = ReplacementEmoji;
                break;
            case StickerPack or FavoriteStickerList.Types.FavoriteSticker:
                Fields(message, "packId", "packKey");
                break;
            case ChatFolder or NotificationProfile:
                Fields(message, "name", "id");
                break;
            case Poll:
                Fields(message, "question", "options", "reactions");
                break;
            case Poll.Types.PollOption:
                Fields(message, "option", "votes");
                break;
            case Poll.Types.PollOption.Types.PollVote:
                Fields(message, "voteCount");
                break;
            case PollTerminateUpdate:
                Fields(message, "question");
                break;
            default:
                WalkFields(message);
                break;
        }
    }

    private void Account(AccountData input)
    {
        input.ProfileKey = RandomBytes(input.ProfileKey);
        if (input.HasUsername)
            input.Username = NextUsername();
        Fields(input, "usernameLink", "givenName", "familyName");
        input.AvatarUrlPath = random.Url(input.AvatarUrlPath);
        input.AvatarUrl = random.Url(input.AvatarUrl);
        Fields(input, "donationSubscriberData", "accountSettings", "backupsSubscriberData", "svrPin", "bioText");
        if (input.BioEmoji.Length != 0)
            input.BioEmoji = ReplacementEmoji;
    }

    private void ContactFields(Contact input)
    {
        if (input.HasAci)
            input.Aci = ServiceId(input.Aci);
        if (input.HasPni)
            input.Pni = ServiceId(input.Pni);
        if (input.HasUsername)
            input.Username = NextUsername();
        if (input.HasE164)
            input.E164 = Phone(input.E164);
        Fields(input, "profileKey", "profileGivenName", "profileFamilyName");
        if (input.HasIdentityKey)
        {
            try
            {
                _ = PublicKey.Deserialize(input.IdentityKey.Span);
                input.IdentityKey = ByteString.CopyFrom(PrivateKey.Deserialize(random.Bytes(32)).GetPublicKey().Serialize());
            }
            catch (CurveException)
            {
                input.IdentityKey = RandomBytes(input.IdentityKey);
            }
        }
        Fields(input, "nickname", "sharedName", "systemGivenName", "systemFamilyName", "systemNickname", "note", "keyTransparencyData");
    }

    private void Badge(GiftBadge gift)
    {
        if (gift.ReceiptCredentialPresentation.IsEmpty)
            return;
        ReceiptCredentialPresentation presentation;
        try
        {
            presentation = ReceiptCredentialPresentation.Deserialize(gift.ReceiptCredentialPresentation.Span);
        }
        catch (FormatException)
        {
            var bytes = random.Bytes(gift.ReceiptCredentialPresentation.Length);
            bytes[0] = gift.ReceiptCredentialPresentation[0];
            gift.ReceiptCredentialPresentation = ByteString.CopyFrom(bytes);
            return;
        }
        var entropy = random.Bytes(32);
        var server = ServerSecretParams.Generate(entropy);
        var request = ReceiptCredentialRequestContext.Create("rrrrrrrrrrrrrrrr"u8, entropy);
        var response = request.Request.Issue(server, presentation.ExpirationTime, presentation.Level, entropy);
        var publicParameters = server.GetPublicParams();
        gift.ReceiptCredentialPresentation = ByteString.CopyFrom(request.Receive(publicParameters, response)
            .Present(publicParameters, entropy).Serialize());
    }

    private static string ContentType(string value)
    {
        int slash = value.IndexOf('/');
        return slash < 0 ? "unknown" : value[..(slash + 1)] + "unknown";
    }

    private static string Body(Text text)
    {
        byte[] original = Encoding.UTF8.GetBytes(text.Body);
        byte[] replacement = Encoding.UTF8.GetBytes(ReplacementBody.ReplaceLineEndings("\n"));
        int length = original.Length < replacement.Length
            ? original.Length : checked(((original.Length - 1) / replacement.Length + 1) * replacement.Length);
        var body = new byte[length];
        for (int position = 0; position < length; position += replacement.Length)
            replacement.AsSpan(0, Math.Min(replacement.Length, length - position)).CopyTo(body.AsSpan(position));
        if (text.BodyRanges.Count != 0)
        {
            for (int position = 0; position + 3 <= original.Length; position++)
            {
                if (original.AsSpan(position, 3).SequenceEqual("\uFFFC"u8))
                    "\uFFFC"u8.CopyTo(body.AsSpan(position));
            }
        }
        return Encoding.UTF8.GetString(body);
    }

    private void WalkFields(IMessage message)
    {
        bool groupUpdate = message.Descriptor.Name.EndsWith("Update", StringComparison.Ordinal) ||
            message is GroupInvitationRevokedUpdate.Types.Invitee;
        foreach (var field in message.Descriptor.Fields.InDeclarationOrder())
        {
            if (field.FieldType == FieldType.Message)
                VisitField(field.Accessor.GetValue(message));
            else if (groupUpdate && (field.Name.EndsWith("Aci", StringComparison.Ordinal) ||
                field.Name is "aci" or "inviteePni" or "inviteeServiceId"))
            {
                if (!field.HasPresence || field.Accessor.HasValue(message))
                    field.Accessor.SetValue(message, ServiceId((ByteString)field.Accessor.GetValue(message)));
            }
            else if (groupUpdate && field.Name is "newGroupName" or "newDescription")
            {
                if (!field.HasPresence || field.Accessor.HasValue(message))
                    field.Accessor.SetValue(message, random.Text((string)field.Accessor.GetValue(message)));
            }
        }
    }

    private void Fields(IMessage message, params string[] names)
    {
        foreach (string name in names)
        {
            var field = message.Descriptor.FindFieldByName(name);
            if (field.HasPresence && !field.Accessor.HasValue(message))
                continue;
            var value = field.Accessor.GetValue(message);
            if (field.FieldType == FieldType.Message)
                VisitField(value);
            else if (field.IsRepeated)
            {
                var list = (IList)value;
                for (int index = 0; index < list.Count; index++)
                    list[index] = Randomize(list[index]!);
            }
            else
                field.Accessor.SetValue(message, Randomize(value));
        }
    }

    private void VisitField(object? value)
    {
        if (value is IMessage message)
            Walk(message);
        else if (value is IEnumerable messages)
        {
            foreach (IMessage child in messages)
                Walk(child);
        }
    }

    private object Randomize(object value) => value switch
    {
        string text => random.Text(text),
        ByteString bytes => RandomBytes(bytes),
        uint => random.UInt32(),
        ulong => random.UInt64(),
        _ => throw new InvalidOperationException("Unsupported scramble field type."),
    };

    private ByteString RandomBytes(ByteString bytes) => ByteString.CopyFrom(random.Bytes(bytes.Length));

    private string NextUsername() => $"user.{++usernames:D2}";

    private ulong Phone(ulong original)
    {
        if (!phones.TryGetValue(original, out ulong value))
        {
            value = 1_555_555_0100UL + (ulong)phones.Count;
            phones.Add(original, value);
        }
        return value;
    }

    private ByteString ServiceId(ByteString original)
    {
        if (original.IsEmpty || original.Length == 16 && !original.Span.ContainsAnyExcept((byte)0))
            return original;
        if (!uuids.TryGetValue(original, out var value))
        {
            byte[] generated = random.Uuid();
            var destination = new byte[original.Length];
            if (original.Length == 17)
            {
                destination[0] = original[0];
                generated.CopyTo(destination, 1);
            }
            else
            {
                destination.AsSpan().Fill(0xff);
                generated.AsSpan(0, Math.Min(destination.Length, generated.Length)).CopyTo(destination);
            }
            value = ByteString.CopyFrom(destination);
            uuids.Add(original, value);
        }
        return value;
    }
}
