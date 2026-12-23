// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/tests/tahini.rs and rust/protocol/src/tahini.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Protocol.Proto.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using LastAct = LibSignal.Protocol.Proto.Storage.TahiniSessionManagementState.Types.LastAct;
using Origin = LibSignal.Protocol.Proto.Storage.SessionStructure.Types.Origin;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies Tahini placement, archive retention, replay handling and direction changes.</summary>
[TestClass]
public sealed class TahiniTests
{
    /// <summary>Checks that decrypting a delayed archived message preserves the new active slot.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task NoPromotionOnArchivedDecrypt(bool preKey)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "establish"));
        if (!preKey)
            await alice.ReceiveAsync(bob, await bob.SendAsync(alice, "ack"));

        var delayed = await alice.SendAsync(bob, "delayed");
        await alice.InitiateAsync(bob);
        await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "new"));
        var before = await bob.RecordAsync(alice);
        byte[] activeId = before.AliceBaseKey.ToArray();
        Assert.AreEqual("delayed", await bob.ReceiveAsync(alice, delayed));
        var after = await bob.RecordAsync(alice);
        CollectionAssert.AreEqual(activeId, after.AliceBaseKey.ToArray());
        Assert.AreEqual(1, after.ArchivedSessionCount);
        Assert.AreEqual(LastAct.ReceiveInactive, after.TahiniState!.LastAct);
        await SessionTests.AssertErrorAsync(SignalProtocolError.DuplicatedMessage, () => bob.ReceiveAsync(alice, delayed));
    }

    /// <summary>Checks that the last-resort prekey replay marker survives archive eviction.</summary>
    [TestMethod]
    public async Task EvictedReplayRejected()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob, oneTime: false);
        var evicted = await alice.SendAsync(bob, "evicted");
        await bob.ReceiveAsync(alice, evicted);
        for (int i = 0; i <= ProtocolLimits.MaxArchivedSessions; i++)
        {
            await alice.InitiateAsync(bob, oneTime: false);
            await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "new"));
        }

        var record = await bob.RecordAsync(alice);
        Assert.AreEqual(ProtocolLimits.MaxArchivedSessions, record.ArchivedSessionCount);
        await SessionTests.AssertErrorAsync(SignalProtocolError.InvalidMessage, () => bob.ReceiveAsync(alice, evicted));
        CollectionAssert.AreEqual(record.Serialize(), (await bob.RecordAsync(alice)).Serialize());
    }

    /// <summary>Checks that an incoming prekey wrapper cannot reference a locally initiated session.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RejectsPreKeyForLocalSession(bool acknowledged)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        var initiation = (PreKeySignalMessage)await alice.SendAsync(bob, "init");
        await bob.ReceiveAsync(alice, initiation);
        if (acknowledged)
            await alice.ReceiveAsync(bob, await bob.SendAsync(alice, "ack"));
        var inner = (SignalMessage)await bob.SendAsync(alice, "regular");
        var wrapped = ProtocolTestPeer.Rewrap(initiation, identity: bob.Identity.IdentityKey, inner: inner);
        await SessionTests.AssertErrorAsync(SignalProtocolError.InvalidMessage, () => alice.ReceiveAsync(bob, wrapped));
        Assert.AreEqual("regular", await alice.ReceiveAsync(bob, inner));
    }

    /// <summary>Checks that the first send is not counted and that deadlock archives the active session.</summary>
    [TestMethod]
    public void DirectionChangeDeadlock()
    {
        var record = new SessionRecord();
        var state = new SessionStructure
        {
            PendingPreKey = new SessionStructure.Types.PendingPreKey(),
            PendingKyberPreKey = new SessionStructure.Types.PendingKyberPreKey(),
        };
        Tahini.OnInitiate(record, state);
        Assert.AreEqual(Origin.LocalNew, state.Origin);
        Assert.AreEqual(LastAct.Unset, record.TahiniState!.LastAct);
        Tahini.OnSend(record);
        Assert.AreEqual(0u, record.TahiniState.DirectionChangeCtr);
        for (int i = 0; i < 3; i++)
        {
            Tahini.OnReceive(record, false);
            Tahini.OnSend(record);
        }
        Assert.IsNotNull(record.Active);
        Tahini.OnReceive(record, false);
        Assert.IsNull(record.Active);
        Assert.AreEqual(0u, record.TahiniState.DirectionChangeCtr);
        var archived = record.ReadArchived(0);
        Assert.IsNull(archived.PendingPreKey);
        Assert.IsNull(archived.PendingKyberPreKey);
    }

    /// <summary>Checks that receipt acknowledges the pending prekeys and that archived placement preserves history.</summary>
    [TestMethod]
    public void AcknowledgmentAndArchivedPlacement()
    {
        var record = new SessionRecord();
        var state = new SessionStructure
        {
            PendingPreKey = new SessionStructure.Types.PendingPreKey(),
            AliceBaseKey = ByteString.CopyFrom([1]),
        };
        Tahini.OnInitiate(record, state);
        Tahini.OnReceiveSessionState(state);
        Assert.AreEqual(Origin.LocalAcked, state.Origin);
        Assert.IsNull(state.PendingPreKey);
        Tahini.OnSend(record);
        var loser = new SessionStructure { AliceBaseKey = ByteString.CopyFrom([0]) };
        Tahini.CommitReceivedInitiation(record, loser, active: false);
        Assert.AreSame(state, record.Active);
        Assert.AreEqual(Origin.Remote, record.ReadArchived(0).Origin);
        Assert.AreEqual(1u, record.TahiniState!.DirectionChangeCtr);
        Assert.AreEqual(LastAct.ReceiveInactive, record.TahiniState.LastAct);
    }
}
