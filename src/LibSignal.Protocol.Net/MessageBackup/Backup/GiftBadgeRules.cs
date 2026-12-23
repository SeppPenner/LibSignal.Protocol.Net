// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/chat/gift_badge.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using LibSignal.MessageBackup.Proto;
using LibSignal.Serialization;
using LibSignal.ZkGroup;
using static LibSignal.MessageBackup.Backup.RecordRules;

namespace LibSignal.MessageBackup.Backup;

internal static class GiftBadgeRules
{
    internal static object Parse(GiftBadge input)
    {
        string state = EnumName(input.State);
        if (state == "FAILED")
        {
            if (!input.ReceiptCredentialPresentation.IsEmpty)
                throw Error("state was FAILED but presentation was non-empty");
            return new { GiftBadge = "Failed" };
        }

        try
        {
            var reader = new BincodeReader(input.ReceiptCredentialPresentation.Span);
            reader.Version(0);
            var proof = LegacyPresentationProof.Read(ref reader, 2);
            ulong expirationTime = reader.UInt64();
            ulong level = reader.UInt64();
            var serial = Bytes(reader.Take(16).ToArray());
            reader.Finish();
            return new
            {
                GiftBadge = new
                {
                    Valid = new
                    {
                        receipt_credential_presentation = new
                        {
                            reserved = 0,
                            proof = new
                            {
                                C_x0 = Bytes(proof.Cx0.Encode()), C_x1 = Bytes(proof.Cx1.Encode()),
                                C_y1 = Bytes(proof.Cy[0].Encode()), C_y2 = Bytes(proof.Cy[1].Encode()),
                                C_V = Bytes(proof.Cv.Encode()), poksho_proof = Bytes(proof.Proof),
                            },
                            receipt_expiration_time = expirationTime, receipt_level = level, receipt_serial_bytes = serial,
                        },
                        state = state switch { "OPENED" => "Opened", "REDEEMED" => "Redeemed", _ => "Unopened" },
                    },
                },
            };
        }
        catch (FormatException error)
        {
            throw new BackupException(BackupError.BackupValidation, "receipt credential presentation failed to deserialize", error);
        }
    }

    private static int[] Bytes(byte[] input) => input.Select(value => (int)value).ToArray();
}
