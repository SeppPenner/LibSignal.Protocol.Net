// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/payment.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using LibSignal.MessageBackup.Proto;
using static LibSignal.MessageBackup.Backup.RecordRules;
using Details = LibSignal.MessageBackup.Proto.PaymentNotification.Types.TransactionDetails;

namespace LibSignal.MessageBackup.Backup;

internal static class PaymentRules
{
    internal static object Parse(PaymentNotification input)
    {
        string? amount = input.HasAmountMob ? Amount(input.AmountMob, "amountMob") : null;
        string? fee = input.HasFeeMob ? Amount(input.FeeMob, "fee") : null;
        object? details = input.TransactionDetails is { } data ? data.PaymentCase switch
        {
            Details.PaymentOneofCase.Transaction => new { Transaction = WithContext("transaction details: ", () => Transaction(data.Transaction)) },
            Details.PaymentOneofCase.FailedTransaction => new { FailedTransaction = EnumName(data.FailedTransaction.Reason) },
            _ => throw Error($"TransactionDetails.payment is a oneof but has no value, with {UnknownFieldsDescription(data)}"),
        } : null;
        return new { PaymentNotification = new { amount, fee, note = input.HasNote ? input.Note : null, details } };
    }

    private static object Transaction(Details.Types.Transaction input)
    {
        var identification = input.MobileCoinIdentification is { } data ? Identification(data) : null;
        ulong? timestamp = input.HasTimestamp ? Timestamp(input.Timestamp, "Transaction.timestamp") : null;
        ulong? blockTimestamp = input.HasBlockTimestamp ? Timestamp(input.BlockTimestamp, "Transaction.blockTimestamp") : null;
        return new
        {
            status = EnumName(input.Status),
            identification, timestamp, block_timestamp = blockTimestamp,
            block_index = input.HasBlockIndex ? input.BlockIndex : (ulong?)null,
            transaction = input.HasTransaction_ ? Hex(input.Transaction_) : null,
            receipt = input.HasReceipt ? Hex(input.Receipt) : null,
        };
    }

    private static object Identification(Details.Types.MobileCoinTxoIdentification input) =>
        (input.KeyImages.Count != 0, input.PublicKey.Count != 0) switch
        {
            (true, false) => new { Sent = new { key_images = input.KeyImages.Select(Hex) } },
            (false, true) => new { Received = new { public_keys = input.PublicKey.Select(Hex) } },
            (false, false) => throw Error("MobileCoinTxoIdentification has neither keyImages nor publicKey values"),
            _ => throw Error("MobileCoinTxoIdentification has keyImages and publicKey values"),
        };

    private static string Amount(string amount, string field)
    {
        var digits = amount.AsSpan();
        int dot = digits.IndexOf('.');
        bool valid = dot < 0
            ? !digits.IsEmpty && Digits(digits)
            : digits.Length > 1 && Digits(digits[..dot]) && Digits(digits[(dot + 1)..]);
        return valid ? amount : throw Error($"\"{field}\" was not parsable");
    }

    private static bool Digits(ReadOnlySpan<char> digits) => !digits.ContainsAnyExceptInRange('0', '9');
}
