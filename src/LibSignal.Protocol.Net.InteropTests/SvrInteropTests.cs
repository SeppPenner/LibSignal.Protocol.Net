// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/net/src/svr2.rs, rust/net/src/svrb.rs and rust/svrb/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Crypto.Ristretto;
using LibSignal.Net;
using LibSignal.Net.Proto.Svr2;
using LibSignal.Svrb;
using LibSignal.Svrb.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup4 = LibSignal.Svrb.Backup4;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Compares offline SVR encodings with official libsignal.</summary>
[TestClass]
public sealed class SvrInteropTests
{
    /// <summary>Round-trips both pending and completed SVR2 backup and migration state through the native API.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Svr2Sessions(bool completed)
    {
        var proto = completed ? new BackupSession { IsCompleted = true } : new BackupSession
        {
            Pin = ByteString.CopyFrom(Enumerable.Repeat((byte)7, 32).ToArray()),
            Data = ByteString.CopyFrom(Enumerable.Repeat((byte)42, 48).ToArray()),
            MaxTries = 5,
        };
        byte[] backup = Svr2BackupSession.Deserialize(proto.ToByteArray()).Serialize();
        byte[] measurement = Enumerable.Repeat((byte)19, 32).ToArray();
        byte[] migration = Svr2MigrationSession.Deserialize(new MigrationSession
        {
            Backup = ByteString.CopyFrom(backup),
            CurrentMrenclave = ByteString.CopyFrom(measurement),
        }.ToByteArray()).Serialize();
        JsonElement official = await Oracle.Instance.callAsync("svr2SessionRoundTrip", new { backup, migration });
        CollectionAssert.AreEqual(backup, Svr2BackupSession.Deserialize(official.GetProperty("backup").GetBytesFromBase64()).Serialize());
        CollectionAssert.AreEqual(migration, Svr2MigrationSession.Deserialize(official.GetProperty("migration").GetBytesFromBase64()).Serialize());
        Assert.AreEqual(completed, official.GetProperty("completed").GetBoolean());
    }

    /// <summary>Decodes native SVRB backup creation requests and checks their canonical encoding.</summary>
    [TestMethod]
    public async Task SvrbBackupCreation()
    {
        byte[] key = Enumerable.Repeat((byte)42, 32).ToArray();
        JsonElement official = await Oracle.Instance.callAsync("svrbPrepare", new { key });
        byte[] secret = official.GetProperty("secretData").GetBytesFromBase64();
        NextBackupPb plan = NextBackupPb.Parser.ParseFrom(secret);
        Assert.AreEqual(32, plan.Backup.PwSalt.Length);
        NextBackupPb canonical = new()
        {
            Backup = new NextBackupPb.Types.Backup { PwSalt = plan.Backup.PwSalt, Backup4 = Backup4.FromProtobuf(plan.Backup.Backup4).ToProtobuf() },
        };
        CollectionAssert.AreEqual(secret, canonical.ToByteArray());
        Assert.IsNotEmpty(plan.Backup.Backup4.Requests);
        byte[] password = new BackupKey(key).DeriveForwardSecrecyPassword(plan.Backup.PwSalt.Span);
        byte[] input = SvrbProtocol.PasswordInput(password);
        Scalar total = Scalar.Zero;
        Scalar zero = Scalar.Zero;
        byte[] encryption = new byte[32];
        var commitments = new List<ByteString>();
        uint? version = null;
        foreach (ByteString wire in plan.Backup.Backup4.Requests)
        {
            Request4 parsed = Request4.Parser.ParseFrom(wire.Span);
            Assert.IsNotNull(parsed.Create);
            Assert.AreEqual(255u, parsed.Create.MaxTries);
            version ??= parsed.Create.Version;
            Assert.AreEqual(version.Value, parsed.Create.Version);
            Assert.AreEqual(32, parsed.Create.AuthCommitment.Length);
            Assert.AreEqual(32, parsed.Create.OprfSecretshare.Length);
            Assert.AreEqual(32, parsed.Create.EncryptionSecretshare.Length);
            Assert.AreEqual(32, parsed.Create.ZeroSecretshare.Length);
            CollectionAssert.AreEqual(wire.ToByteArray(), parsed.ToByteArray());
            Assert.IsTrue(Scalar.TryFromCanonicalBytes(parsed.Create.OprfSecretshare.Span, out Scalar oprf));
            Assert.IsTrue(Scalar.TryFromCanonicalBytes(parsed.Create.ZeroSecretshare.Span, out Scalar zeroShare));
            total += oprf;
            zero += zeroShare;
            SvrbProtocol.Xor(parsed.Create.EncryptionSecretshare.Span, encryption);
            commitments.Add(parsed.Create.AuthCommitment);
        }
        Assert.AreEqual(Scalar.Zero, zero);
        byte[] auth = SvrbProtocol.AuthSecret(input, RistrettoPoint.FromUniformBytes(input) * total);
        Assert.HasCount(1, commitments);
        CollectionAssert.AreEqual((RistrettoPoint.BasePoint * SvrbProtocol.AuthorizationScalar(auth, 1)).Encode(),
            commitments[0].ToByteArray());
        CollectionAssert.AreEqual(plan.Backup.Backup4.Output.ToByteArray(), SvrbProtocol.EncryptionKey(encryption, auth));
    }
}
