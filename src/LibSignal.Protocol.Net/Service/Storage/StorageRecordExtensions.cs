// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/storage/AccountRecordExtensions.kt,
// ContactRecordExtensions.kt, StoryDistributionListRecordExtensions.kt and IAPSubscriptionId.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto.Storage;
using StoragePayments = LibSignal.Service.Proto.Storage.Payments;
using SubscriberData = LibSignal.Service.Proto.Storage.AccountRecord.Types.IAPSubscriberData;

namespace LibSignal.Service.Storage;

/// <summary>A subscription identifier from the store that originated the purchase.</summary>
public abstract record InAppSubscriptionId
{
    private InAppSubscriptionId() { }

    /// <summary>A Google Play Billing subscription identifier.</summary>
    /// <param name="PurchaseToken">The purchase token issued by Google Play.</param>
    public sealed record GooglePlay(string PurchaseToken) : InAppSubscriptionId;

    /// <summary>An Apple App Store subscription identifier.</summary>
    /// <param name="OriginalTransactionId">The original App Store transaction ID.</param>
    public sealed record Apple(ulong OriginalTransactionId) : InAppSubscriptionId;

    /// <summary>Reads the purchase identifier from an account record, if present and valid.</summary>
    public static InAppSubscriptionId? FromProto(SubscriberData? value) => value switch
    {
        { HasPurchaseToken: true } when !string.IsNullOrWhiteSpace(value.PurchaseToken) => new GooglePlay(value.PurchaseToken),
        { HasOriginalTransactionId: true } => new Apple(value.OriginalTransactionId),
        _ => null
    };
}

/// <summary>Reads identifiers and updates optional payment and subscriber fields in storage records.</summary>
public static class StorageRecordExtensions
{
    /// <summary>Reads an account identifier from its current binary or legacy text field.</summary>
    public static Aci? GetAci(this ContactRecord record) =>
        ServiceIdentifiers.ParseAci(record.Aci, record.AciBinary.Span);

    /// <summary>Reads a phone number identifier from its current binary or legacy text field.</summary>
    public static Pni? GetPni(this ContactRecord record) => ServiceIdentifiers.ParsePni(record.Pni, record.PniBinary.Span);

    /// <summary>Reads a pinned contact's service identifier, preferring its binary value.</summary>
    public static ServiceId? GetServiceId(this AccountRecord.Types.PinnedConversation.Types.Contact contact) =>
        ServiceIdentifiers.Parse(contact.ServiceId, contact.ServiceIdBinary.Span);

    /// <summary>Reads valid recipients in order, preferring the binary list when present.</summary>
    public static IReadOnlyList<ServiceId> GetRecipients(this StoryDistributionListRecord record)
    {
        IEnumerable<ServiceId?> ids = record.RecipientServiceIdsBinary.Count != 0
            ? record.RecipientServiceIdsBinary.Select(bytes => ServiceIdentifiers.Parse(null, bytes.Span))
            : record.RecipientServiceIds.Select(ServiceId.Parse);
        return ids.OfType<ServiceId>().ToArray();
    }

    /// <summary>Sets the payment state, requiring valid entropy to enable payments.</summary>
    public static void SetPayments(this AccountRecord record, bool enabled, ByteString? entropy)
    {
        bool validEntropy = entropy?.Length == Payments.PaymentsConstants.EntropyLength;
        record.Payments = new StoragePayments
        {
            Enabled = enabled && validEntropy,
            Entropy = validEntropy ? entropy! : ByteString.Empty
        };
    }

    /// <summary>Sets or clears the donation subscription fields.</summary>
    public static void SetSubscriber(this AccountRecord record, ByteString subscriberId, string currencyCode)
    {
        bool valid = subscriberId.Length == 32 && !string.IsNullOrWhiteSpace(currencyCode);
        record.SubscriberId = valid ? subscriberId : ByteString.Empty;
        record.SubscriberCurrencyCode = valid ? currencyCode : string.Empty;
    }

    /// <summary>Sets or clears the backup subscription fields.</summary>
    public static void SetBackupSubscriber(this AccountRecord record, ByteString subscriberId, InAppSubscriptionId? subscription)
    {
        record.BackupSubscriberData = subscriberId.Length != 32 ? null : subscription switch
        {
            InAppSubscriptionId.GooglePlay google when !string.IsNullOrWhiteSpace(google.PurchaseToken) =>
                new SubscriberData { SubscriberId = subscriberId, PurchaseToken = google.PurchaseToken },
            InAppSubscriptionId.Apple apple =>
                new SubscriberData { SubscriberId = subscriberId, OriginalTransactionId = apple.OriginalTransactionId },
            _ => null
        };
    }

}
