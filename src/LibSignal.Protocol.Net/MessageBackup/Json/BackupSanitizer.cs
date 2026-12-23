// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/json/sanitize.rs (libsignal v0.110.0).

#nullable enable

using Google.Protobuf;
using LibSignal.MessageBackup.Proto;

namespace LibSignal.MessageBackup.Json;

internal static class BackupSanitizer
{
    internal static void Sanitize(IMessage message)
    {
        switch (message)
        {
            case BackupInfo header:
                header.MediaRootBackupKey = ByteString.Empty;
                break;
            case Frame frame when frame.ChatItem is { HasExpiresInMs: true }:
                frame.ClearItem();
                break;
            case AccountData account:
                account.ProfileKey = ByteString.Empty;
                account.SvrPin = "";
                break;
            case AccountData.Types.UsernameLink link:
                link.Entropy = ByteString.Empty;
                break;
            case AccountData.Types.SubscriberData donation:
                donation.SubscriberId = ByteString.Empty;
                break;
            case AccountData.Types.IAPSubscriberData subscription:
                subscription.SubscriberId = ByteString.Empty;
                if (subscription.HasPurchaseToken)
                    subscription.PurchaseToken = "";
                if (subscription.HasOriginalTransactionId)
                    subscription.OriginalTransactionId = 0;
                break;
            case Contact contact:
                contact.ClearProfileKey();
                break;
            case Group group:
                group.MasterKey = ByteString.Empty;
                break;
            case Group.Types.GroupSnapshot snapshot:
                snapshot.InviteLinkPassword = ByteString.Empty;
                break;
            case CallLink callLink:
                callLink.RootKey = ByteString.Empty;
                callLink.ClearAdminKey();
                break;
            case ChatItem item:
                for (int index = item.Revisions.Count - 1; index >= 0; index--)
                {
                    if (item.Revisions[index].HasExpiresInMs)
                        item.Revisions.RemoveAt(index);
                }
                break;
            case PaymentNotification.Types.TransactionDetails.Types.Transaction transaction:
                transaction.ClearTransaction_();
                transaction.ClearReceipt();
                break;
            case GiftBadge gift:
                gift.ReceiptCredentialPresentation = ByteString.Empty;
                break;
            case ViewOnceMessage viewOnce:
                viewOnce.Attachment = null;
                break;
            case FilePointer.Types.LocatorInfo locator:
                locator.Key = ByteString.Empty;
                locator.ClearLocalKey();
                break;
            case Sticker sticker:
                sticker.PackKey = ByteString.Empty;
                break;
            case StickerPack pack:
                pack.PackKey = ByteString.Empty;
                break;
            case FavoriteStickerList.Types.FavoriteSticker favorite:
                favorite.PackKey = ByteString.Empty;
                break;
        }
    }
}
