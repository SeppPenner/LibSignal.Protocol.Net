// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/tests/tahini.rs and rust/protocol/src/tahini.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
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

    /// <summary>Converges after seeded send and delivery schedules, including schedules with archives.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(1, false)]
    [DataRow(707, false)]
    [DataRow(20261223, false)]
    [DataRow(0, true)]
    [DataRow(1, true)]
    [DataRow(707, true)]
    [DataRow(20261223, true)]
    public async Task SeededConversationConverges(int seed, bool archive)
    {
        var actions = new Random(seed);
        var peers = new[] { new ProtocolTestPeer(), new ProtocolTestPeer() };
        var queues = new[] { new Queue<CiphertextMessage>(), new Queue<CiphertextMessage>() };
        await peers[0].InitiateAsync(peers[1]);
        await Send(0, "establish");
        Assert.AreEqual("establish", await Deliver(0, strict: true));

        int events = actions.Next(archive ? 64 : 32);
        for (int i = 0; i < events; i++)
        {
            int sender = actions.Next(2);
            switch (actions.Next(archive ? 3 : 2))
            {
                case 0:
                    await Send(sender, "message");
                    break;
                case 1:
                    await Deliver(sender);
                    break;
                default:
                    var state = await peers[sender].Sessions.LoadSessionAsync(peers[1 - sender].Address);
                    if (state?.Active is not null)
                        await peers[sender].ArchiveAsync(peers[1 - sender]);
                    break;
            }
        }

        for (int sender = 0; sender < queues.Length; sender++)
            while (queues[sender].Count > 0)
                await Deliver(sender);

        for (int round = 0; round < 10 && !await SameActiveSession(); round++)
        {
            await peers[0].InitiateAsync(peers[1]);
            await peers[1].InitiateAsync(peers[0]);
            for (int sender = 0; sender < peers.Length; sender++)
            {
                await Send(sender, "converge");
                await Deliver(sender);
            }
        }

        Assert.IsTrue(await SameActiveSession(), $"Peers did not converge with seed {seed} (archive={archive}).");
        await Send(0, "post-converge a2b");
        Assert.AreEqual("post-converge a2b", await Deliver(0, strict: true));
        await Send(1, "post-converge b2a");
        Assert.AreEqual("post-converge b2a", await Deliver(1, strict: true));

        async Task Send(int sender, string text)
        {
            var origin = peers[sender];
            var recipient = peers[1 - sender];
            if ((await origin.Sessions.LoadSessionAsync(recipient.Address))?.Active is null)
                await origin.InitiateAsync(recipient);
            queues[sender].Enqueue(await origin.SendAsync(recipient, text));
        }

        async Task<string?> Deliver(int sender, bool strict = false)
        {
            if (!queues[sender].TryDequeue(out var message))
                return null;
            try
            {
                return await peers[1 - sender].ReceiveAsync(peers[sender], message);
            }
            catch (SignalProtocolException error) when (!strict && error.Error is SignalProtocolError.InvalidMessage or
                SignalProtocolError.InvalidPreKeyId or SignalProtocolError.DuplicatedMessage or SignalProtocolError.SessionNotFound)
            {
                return null;
            }
        }

        async Task<bool> SameActiveSession()
        {
            var first = await peers[0].Sessions.LoadSessionAsync(peers[1].Address);
            var second = await peers[1].Sessions.LoadSessionAsync(peers[0].Address);
            return first?.Active is { } current && second?.Active is { } remote && current.AliceBaseKey.Equals(remote.AliceBaseKey);
        }
    }
}
