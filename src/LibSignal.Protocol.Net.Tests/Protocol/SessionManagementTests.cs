// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/session_management/tests.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using LastAct = LibSignal.Protocol.Proto.Storage.TahiniSessionManagementState.Types.LastAct;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies Tahini receive history under simultaneous session initiation.</summary>
[TestClass]
public sealed class SessionManagementTests
{
    /// <summary>Checks direction tracking and the deadlock threshold on a fresh archived initiation.</summary>
    [TestMethod]
    [DataRow(LastAct.Send, 0u, 1u, false)]
    [DataRow(LastAct.Send, 4u, 5u, false)]
    [DataRow(LastAct.Send, 5u, 0u, true)]
    [DataRow(LastAct.ReceiveInactive, 5u, 5u, false)]
    [DataRow(LastAct.ReceiveActive, 3u, 3u, false)]
    [DataRow(LastAct.Unset, 0u, 0u, false)]
    public async Task FreshLosingInitiationRecordsReceive(LastAct lastAct, uint counter, uint expected, bool archives)
    {
        var (receiver, sender, message) = await CrossedInitiationsAsync();
        var before = await SetHistoryAsync(receiver, sender, lastAct, counter);
        byte[] activeId = before.AliceBaseKey.ToArray();
        byte[] incomingId = (await sender.RecordAsync(receiver)).AliceBaseKey.ToArray();
        Assert.AreEqual("hello", await receiver.ReceiveAsync(sender, message));

        var after = await receiver.RecordAsync(sender);
        Assert.AreEqual(LastAct.ReceiveInactive, after.TahiniState!.LastAct);
        Assert.AreEqual(expected, after.TahiniState.DirectionChangeCtr);
        Assert.AreEqual(archives, after.Active is null);
        int? archivedIndex = after.FindSession(incomingId);
        Assert.IsNotNull(archivedIndex);
        Assert.IsGreaterThanOrEqualTo(0, archivedIndex.Value);
        if (archives)
        {
            Assert.AreEqual(2, after.ArchivedSessionCount);
            Assert.AreEqual("another", await receiver.ReceiveAsync(sender, await sender.SendAsync(receiver, "another")));
            Assert.IsNull((await receiver.RecordAsync(sender)).Active);
        }
        else
        {
            CollectionAssert.AreEqual(activeId, after.AliceBaseKey.ToArray());
        }
    }

    /// <summary>Checks that failed authentication and replay rejection preserve receive history.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RejectedInitiationPreservesHistory(bool replay)
    {
        var (receiver, sender, message) = await CrossedInitiationsAsync();
        var before = await SetHistoryAsync(receiver, sender, LastAct.Send, Tahini.MaxDirectionChanges);
        var identity = await receiver.Identities.GetIdentityAsync(sender.Address);
        PreKeySignalMessage rejected;
        if (replay)
        {
            await receiver.Store.MarkKyberPreKeyUsedAsync(message.KyberPreKeyId!.Value, message.SignedPreKeyId, message.BaseKey);
            rejected = message;
        }
        else
        {
            byte[] corrupt = message.Message.Serialize();
            corrupt[^1] ^= 1;
            rejected = ProtocolTestPeer.Rewrap(message, inner: SignalMessage.Deserialize(corrupt));
        }

        await SessionTests.AssertErrorAsync(SignalProtocolError.InvalidMessage, () => receiver.ReceiveAsync(sender, rejected));
        CollectionAssert.AreEqual(before.Serialize(), (await receiver.RecordAsync(sender)).Serialize());
        Assert.AreEqual(identity, await receiver.Identities.GetIdentityAsync(sender.Address));
        if (!replay)
        {
            Assert.AreEqual("hello", await receiver.ReceiveAsync(sender, message));
            Assert.IsNull((await receiver.RecordAsync(sender)).Active);
        }
    }

    private static async Task<(ProtocolTestPeer Receiver, ProtocolTestPeer Sender, PreKeySignalMessage Message)>
        CrossedInitiationsAsync()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        await bob.InitiateAsync(alice);
        var fromAlice = (PreKeySignalMessage)await alice.SendAsync(bob, "hello");
        var fromBob = (PreKeySignalMessage)await bob.SendAsync(alice, "hello");
        return fromAlice.BaseKey.Serialize().AsSpan().SequenceCompareTo(fromBob.BaseKey.Serialize()) > 0
            ? (alice, bob, fromBob) : (bob, alice, fromAlice);
    }

    private static async Task<SessionRecord> SetHistoryAsync(ProtocolTestPeer receiver, ProtocolTestPeer sender,
        LastAct act, uint count)
    {
        var record = await receiver.RecordAsync(sender);
        record.EnsureTahini().LastAct = act;
        record.EnsureTahini().DirectionChangeCtr = count;
        await receiver.Sessions.StoreSessionAsync(sender.Address, record);
        return record;
    }
}
