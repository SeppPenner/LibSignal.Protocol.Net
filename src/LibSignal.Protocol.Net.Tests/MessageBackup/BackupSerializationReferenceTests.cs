// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/serialize.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

public sealed partial class BackupUpdatePayloadTests
{
    /// <summary>Compares the original empty-collection snapshot byte for byte with the upstream JSON fixture.</summary>
    [TestMethod]
    public void OriginalComparableSerialization()
    {
        var header = new BackupInfo
        {
            Version = 1,
            BackupTimeMs = ReferenceTimestamp,
            MediaRootBackupKey = ByteString.CopyFrom(Enumerable.Repeat((byte)0xab, 32).ToArray()),
            CurrentAppVersion = "libsignal-testing 0.0.2",
            FirstAppVersion = "libsignal-testing 0.0.1",
        };
        var state = new BackupState(header, BackupPurpose.RemoteBackup, keepComparable: true);
        AccountData account = BackupAccountPermutationTests.MakeAccount();
        state.Add(new Frame { Account = account });
        var error = Assert.ThrowsExactly<BackupException>(() => state.Complete());
        Assert.AreEqual(BackupError.BackupCompletion, error.Error);
        Assert.AreEqual("no Self recipient found", error.Message);

        string target = Path.Combine(AppContext.BaseDirectory, "MessageBackup", "Resources", "expected_serialized_backup.json");
        string expected = File.ReadAllText(target).ReplaceLineEndings("\n");
        Assert.AreEqual(expected, state.RenderComparable(AccountDataRules.Parse(account)));
    }
}
