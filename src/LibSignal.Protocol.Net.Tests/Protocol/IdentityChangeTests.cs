// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/tests/identity_changes.rs (libsignal v0.110.0).

#nullable enable

using System.Threading.Tasks;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies approval and trust checks following an identity change.</summary>
[TestClass]
public sealed class IdentityChangeTests
{
    /// <summary>Checks that archived receives report safety number changes without replacing the trusted identity.</summary>
    [TestMethod]
    [DataRow("Android", false)]
    [DataRow("iOS", false)]
    [DataRow("Desktop", false)]
    [DataRow("Android", true)]
    [DataRow("iOS", true)]
    [DataRow("Desktop", true)]
    public async Task ArchivedReceivesPreserveTrustedIdentity(string behavior, bool preKey)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer(behavior: behavior);
        var replacement = new ProtocolTestPeer(alice.Address);
        var identities = (ClientIdentityStore)bob.Identities;
        await alice.InitiateAsync(bob);
        await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "establish"));
        if (!preKey)
            await alice.ReceiveAsync(bob, await bob.SendAsync(alice, "ack"));
        var delayed = await alice.SendAsync(bob, "delayed");

        await replacement.InitiateAsync(bob);
        await bob.ReceiveAsync(replacement, await replacement.SendAsync(bob, "replace"));
        int saveCalls = identities.SaveCalls;
        Assert.AreEqual(1, identities.SafetyNumberChanges);
        var active = await bob.RecordAsync(replacement);
        Assert.AreEqual("delayed", await bob.ReceiveAsync(alice, delayed));
        Assert.AreEqual(2, identities.SafetyNumberChanges);
        Assert.AreEqual(saveCalls, identities.SaveCalls);
        Assert.AreEqual(replacement.Identity.IdentityKey, await identities.GetIdentityAsync(alice.Address));
        CollectionAssert.AreEqual(active.AliceBaseKey.ToArray(), (await bob.RecordAsync(replacement)).AliceBaseKey.ToArray());

        await SessionTests.AssertErrorAsync(SignalProtocolError.UntrustedIdentity, () => bob.SendAsync(replacement, "blocked"));
        identities.Approve(replacement.Address);
        Assert.AreEqual("approved", await replacement.ReceiveAsync(bob, await bob.SendAsync(replacement, "approved")));
        Assert.AreEqual(3, identities.SafetyNumberChanges);
    }

    /// <summary>Checks that a changed identity takes precedence over a simultaneous session tiebreaker.</summary>
    [TestMethod]
    [DataRow("Android")]
    [DataRow("iOS")]
    [DataRow("Desktop")]
    public async Task IdentityChangeSupersedesUnacknowledgedSession(string behavior)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer(behavior: behavior);
        var replacement = new ProtocolTestPeer(alice.Address);
        await bob.InitiateAsync(alice);
        byte[] oldId = (await bob.RecordAsync(alice)).AliceBaseKey.ToArray();
        await replacement.InitiateAsync(bob);
        var changed = (PreKeySignalMessage)await replacement.SendAsync(bob, "replacement");
        Assert.AreEqual("replacement", await bob.ReceiveAsync(replacement, changed));
        var record = await bob.RecordAsync(replacement);
        CollectionAssert.AreEqual(changed.BaseKey.Serialize(), record.AliceBaseKey.ToArray());
        Assert.AreEqual(0, record.FindSession(oldId));
        Assert.AreEqual(replacement.Identity.IdentityKey, await bob.Identities.GetIdentityAsync(alice.Address));
    }

    /// <summary>Checks that an identity replacement archives sibling sessions and keeps the accepted session.</summary>
    [TestMethod]
    [DataRow("Android")]
    [DataRow("iOS")]
    [DataRow("Desktop")]
    public async Task IdentityChangeArchivesSiblings(string behavior)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer(behavior: behavior);
        var siblingAddress = new ProtocolAddress(alice.Address.Name, new DeviceId(2));
        var sibling = new ProtocolTestPeer(siblingAddress, alice.Identity);
        var replacement = new ProtocolTestPeer(alice.Address);
        await alice.InitiateAsync(bob);
        await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "first device"));
        await sibling.InitiateAsync(bob);
        await bob.ReceiveAsync(sibling, await sibling.SendAsync(bob, "second device"));
        await replacement.InitiateAsync(bob);
        await bob.ReceiveAsync(replacement, await replacement.SendAsync(bob, "new identity"));
        Assert.IsNotNull((await bob.RecordAsync(replacement)).Active);
        Assert.IsNull((await bob.RecordAsync(sibling)).Active);
        Assert.AreEqual(replacement.Identity.IdentityKey, await bob.Identities.GetIdentityAsync(siblingAddress));
    }

    /// <summary>Checks that accepting a fetched bundle and exchanging messages reports an identity change once.</summary>
    [TestMethod]
    [DataRow("Android")]
    [DataRow("iOS")]
    [DataRow("Desktop")]
    public async Task IdentityLearnedFromBundleReportedOnce(string behavior)
    {
        var oldAlice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer(behavior: behavior);
        await oldAlice.InitiateAsync(bob);
        await ExchangeAsync(oldAlice, bob);
        var alice = new ProtocolTestPeer(oldAlice.Address);
        var bundle = await alice.BundleAsync();
        var identities = (ClientIdentityStore)bob.Identities;
        int changes = identities.SafetyNumberChanges;
        await identities.SaveIdentityAsync(alice.Address, bundle.IdentityKey);
        Assert.AreEqual(changes + 1, identities.SafetyNumberChanges);
        identities.Approve(alice.Address);
        await Session.ProcessPreKeyBundleAsync(alice.Address, bob.Address, bob.Sessions, identities, bundle, ProtocolTestPeer.Now);
        await ExchangeAsync(bob, alice);
        Assert.AreEqual(changes + 1, identities.SafetyNumberChanges);
    }

    /// <summary>Checks that delayed initiation from a retired identity recovers via Tahini deadlock detection.</summary>
    [TestMethod]
    [DataRow("Android")]
    [DataRow("iOS")]
    [DataRow("Desktop")]
    public async Task DelayedUnseenInitiationRecoversWithoutPromotion(string behavior)
    {
        var oldAlice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer(behavior: behavior);
        await oldAlice.InitiateAsync(bob);
        var delayed = await oldAlice.SendAsync(bob, "delayed");
        var alice = new ProtocolTestPeer(oldAlice.Address);
        await alice.InitiateAsync(bob);
        Assert.AreEqual("current", await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "current")));
        var identities = (ClientIdentityStore)bob.Identities;
        identities.Approve(alice.Address);
        await ExchangeAsync(alice, bob);
        byte[] currentSid = (await alice.RecordAsync(bob)).AliceBaseKey.ToArray();

        Assert.AreEqual("delayed", await bob.ReceiveAsync(oldAlice, delayed));
        Assert.AreEqual(oldAlice.Identity.IdentityKey, await identities.GetIdentityAsync(alice.Address));
        identities.Approve(oldAlice.Address);
        var orphaned = await bob.SendAsync(alice, "retry me");
        await SessionTests.AssertErrorAsync(SignalProtocolError.InvalidMessage, () => alice.ReceiveAsync(bob, orphaned));
        for (int i = 0; i < 10; i++)
        {
            Assert.AreEqual("current identity", await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "current identity")));
            var record = await bob.RecordAsync(alice);
            Assert.AreEqual(oldAlice.Identity.IdentityKey, await identities.GetIdentityAsync(alice.Address));
            if (record.Active is null)
                break;
            CollectionAssert.AreNotEqual(currentSid, record.AliceBaseKey.ToArray());
            await bob.SendAsync(alice, "orphaned");
        }
        Assert.IsNull((await bob.RecordAsync(alice)).Active);
        await identities.SaveIdentityAsync(alice.Address, alice.Identity.IdentityKey);
        identities.Approve(alice.Address);
        await bob.InitiateAsync(alice);
        CollectionAssert.AreNotEqual(currentSid, (await bob.RecordAsync(alice)).AliceBaseKey.ToArray());
        await ExchangeAsync(bob, alice);
    }

    /// <summary>Checks that replaying an evicted initiation cannot restore an older identity.</summary>
    [TestMethod]
    [DataRow("Android")]
    [DataRow("iOS")]
    [DataRow("Desktop")]
    public async Task ReplayCannotRestoreEvictedIdentity(string behavior)
    {
        var oldAlice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer(behavior: behavior);
        await oldAlice.InitiateAsync(bob, oneTime: false);
        var replay = await oldAlice.SendAsync(bob, "old identity");
        await bob.ReceiveAsync(oldAlice, replay);
        var alice = new ProtocolTestPeer(oldAlice.Address);
        for (int i = 0; i < 5; i++)
        {
            await alice.InitiateAsync(bob);
            await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "current identity"));
        }
        var identities = (ClientIdentityStore)bob.Identities;
        int saves = identities.SaveCalls;
        byte[] state = (await bob.RecordAsync(alice)).Serialize();
        await SessionTests.AssertErrorAsync(SignalProtocolError.InvalidMessage, () => bob.ReceiveAsync(oldAlice, replay));
        Assert.AreEqual(saves, identities.SaveCalls);
        Assert.AreEqual(alice.Identity.IdentityKey, await identities.GetIdentityAsync(alice.Address));
        CollectionAssert.AreEqual(state, (await bob.RecordAsync(alice)).Serialize());
        identities.Approve(alice.Address);
        await ExchangeAsync(bob, alice);
    }

    /// <summary>Checks that delayed traffic from an archived identity still runs the receiving trust policy.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ArchivedReceivesStillCheckTrust(bool preKey)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        var newAlice = new ProtocolTestPeer(alice.Address);
        await alice.InitiateAsync(bob);
        await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "establish"));
        if (!preKey)
            await alice.ReceiveAsync(bob, await bob.SendAsync(alice, "ack"));
        var delayed = await alice.SendAsync(bob, "delayed");

        await newAlice.InitiateAsync(bob);
        var changed = await newAlice.SendAsync(bob, "replacement");
        await SessionTests.AssertErrorAsync(SignalProtocolError.UntrustedIdentity, () => bob.ReceiveAsync(newAlice, changed));
        await bob.Store.SaveIdentityAsync(alice.Address, newAlice.Identity.IdentityKey);
        Assert.AreEqual("replacement", await bob.ReceiveAsync(newAlice, changed));

        var record = await bob.RecordAsync(newAlice);
        Assert.AreEqual(1, record.ArchivedSessionCount);
        await SessionTests.AssertErrorAsync(SignalProtocolError.UntrustedIdentity, () => bob.ReceiveAsync(alice, delayed));
        CollectionAssert.AreEqual(record.Serialize(), (await bob.RecordAsync(newAlice)).Serialize());
        Assert.AreEqual(newAlice.Identity.IdentityKey, await bob.Store.GetIdentityAsync(alice.Address));
    }

    /// <summary>Checks that an outgoing message refuses a session whose identity differs from the trusted one.</summary>
    [TestMethod]
    public async Task SendingRequiresTrustedIdentity()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        await alice.Store.SaveIdentityAsync(bob.Address, IdentityKeyPair.Generate().IdentityKey);
        var before = await alice.RecordAsync(bob);
        await SessionTests.AssertErrorAsync(SignalProtocolError.UntrustedIdentity, () => alice.SendAsync(bob, "message"));
        CollectionAssert.AreEqual(before.Serialize(), (await alice.RecordAsync(bob)).Serialize());
    }

    /// <summary>Checks that identity association considers both the key and service ID.</summary>
    [TestMethod]
    public void SameAccountRequiresServiceIdAndKey()
    {
        var alice = new ProtocolTestPeer();
        var otherDevice = new ProtocolAddress(alice.Address.Name, new DeviceId(2));
        var differentKey = IdentityKeyPair.Generate().IdentityKey;
        Assert.IsTrue(alice.Identity.IdentityKey.IsSameAccount(alice.Address, alice.Identity.IdentityKey, otherDevice));
        Assert.IsFalse(alice.Identity.IdentityKey.IsSameAccount(alice.Address, differentKey, otherDevice));
        var malformed = new ProtocolAddress("+12025551234", new DeviceId(1));
        Assert.IsFalse(alice.Identity.IdentityKey.IsSameAccount(malformed, alice.Identity.IdentityKey, malformed));
    }

    private static async Task ExchangeAsync(ProtocolTestPeer sender, ProtocolTestPeer recipient)
    {
        Assert.AreEqual("hello", await recipient.ReceiveAsync(sender, await sender.SendAsync(recipient, "hello")));
        Assert.AreEqual("reply", await sender.ReceiveAsync(recipient, await recipient.SendAsync(sender, "reply")));
    }
}
