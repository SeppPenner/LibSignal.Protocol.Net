// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/{account_data,chat/group}.rs and
// rust/message-backup/src/scramble.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Checks canonical backup fields and optional payment scrubbing.</summary>
[TestClass]
public sealed class BackupParityTests
{
    /// <summary>Keeps the path as received when checking whether an avatar URL is the root.</summary>
    [TestMethod]
    [DataRow("https://cdn.signal.org/.", true)]
    [DataRow("https://cdn.signal.org/./?size=5", true)]
    [DataRow("https://cdn.signal.org/", false)]
    [DataRow("https://cdn.signal.org/?size=5", false)]
    public void AvatarUrlPath(string url, bool accepted)
    {
        var account = BackupAccountPermutationTests.MakeAccount();
        account.AvatarUrl = url;
        using var source = Frames(account);
        var result = MessageBackup.ValidateUnencrypted(source, BackupPurpose.RemoteBackup);
        Assert.AreEqual(accepted, result.IsValid);
        if (!accepted)
            StringAssert.Contains(result.Error!.Message, "avatar URL has no path");
    }

    /// <summary>Uses the upstream enum shapes and field order in the comparable group updates.</summary>
    [TestMethod]
    public void GroupUpdateProjection()
    {
        var aci = ByteString.CopyFrom(Convert.FromHexString("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        var update = new GroupChangeChatUpdate
        {
            Updates =
            {
                new GroupChangeChatUpdate.Types.Update { GroupV2MigrationUpdate = new() },
                new GroupChangeChatUpdate.Types.Update { GroupV2MigrationSelfInvitedUpdate = new() },
                new GroupChangeChatUpdate.Types.Update
                {
                    GroupMemberAddedUpdate = new() { NewMemberAci = aci, InviterAci = aci, HadOpenInvitation = true },
                },
                new GroupChangeChatUpdate.Types.Update
                {
                    GroupExpirationTimerUpdate = new() { UpdaterAci = aci, ExpiresInMs = 123 },
                },
            },
        };
        using var source = Frames(BackupAccountPermutationTests.MakeAccount(),
            new() { Recipient = new() { Id = 2, Group = BackupGroupDistributionTests.MakeGroup() } },
            new() { Chat = new() { Id = 1, RecipientId = 2 } },
            new() { ChatItem = new() { AuthorId = 1, ChatId = 1, Directionless = new(), DateSent = 1_715_636_551_000,
                UpdateMessage = new() { GroupChange = update } } });

        using var json = JsonDocument.Parse(ComparableBackup.Read(source, BackupPurpose.RemoteBackup).Json);
        var updates = json.RootElement.GetProperty("chats")[0].GetProperty("items")[0].GetProperty("message")
            .GetProperty("Update").GetProperty("GroupChange").GetProperty("updates");
        Assert.AreEqual(
            """["GroupV2MigrationUpdate","GroupV2MigrationSelfInvitedUpdate",{"GroupMemberAddedUpdate":{"updaterAci":null,"newMemberAci":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","inviterAci":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","hadOpenInvitation":true}},{"GroupExpirationTimerUpdate":{"updaterAci":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","expiresInMs":123}}]""",
            JsonSerializer.Serialize(updates));
    }

    /// <summary>Replaces each present payment field without populating an absent one.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public void ScrambledPayment(bool amount, bool fee)
    {
        var payment = new PaymentNotification();
        if (amount)
            payment.AmountMob = "28.476";
        if (fee)
            payment.FeeMob = ".37";
        var frame = new Frame { ChatItem = new() { PaymentNotification = payment } };
        var scrubbed = new BackupScrambler().Scramble(frame).ChatItem.PaymentNotification;
        Assert.AreEqual(amount, scrubbed.HasAmountMob);
        Assert.AreEqual(fee, scrubbed.HasFeeMob);
        Assert.AreEqual(amount ? "1.0" : "", scrubbed.AmountMob);
        Assert.AreEqual(fee ? "0.1" : "", scrubbed.FeeMob);
    }

    internal static MemoryStream Frames(AccountData account, params Frame[] extras)
    {
        var source = new MemoryStream();
        BackupFrames.Write(source, new BackupInfo { MediaRootBackupKey = ByteString.CopyFrom(new byte[32]) },
            [new Frame { Account = account }, new Frame { Recipient = new() { Id = 1, Self = new() } }, .. extras]);
        source.Position = 0;
        return source;
    }
}
