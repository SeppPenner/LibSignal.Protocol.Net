// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/tests/session.rs and rust/protocol/src/session_management/tests.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies prekey establishment, ratchet progression and session failure paths.</summary>
[TestClass]
public sealed class SessionTests
{
    /// <summary>Establishes a session with or without a one-time prekey, including identifier zero.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task BasicPreKey(bool oneTime)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob, oneTime);
        var initial = (PreKeySignalMessage)await alice.SendAsync(bob, "initial");
        Assert.AreEqual(oneTime ? 0u : (uint?)null, initial.PreKeyId);
        Assert.AreEqual(0u, initial.KyberPreKeyId);
        Assert.AreEqual("initial", await bob.ReceiveAsync(alice, initial));
        Assert.IsEmpty(bob.Store.PreKeyStore.KeyIds);
        var reply = await bob.SendAsync(alice, "response");
        Assert.IsInstanceOfType<SignalMessage>(reply);
        Assert.AreEqual("response", await alice.ReceiveAsync(bob, reply));
        Assert.IsInstanceOfType<SignalMessage>(await alice.SendAsync(bob, "acknowledged"));
        var record = await alice.RecordAsync(bob);
        Assert.AreEqual(4u, record.SessionVersion);
        Assert.IsGreaterThan(0, record.CurrentPqState!.Value.Length);
        Assert.IsGreaterThan(0, initial.Message.PqRatchet.Length);
        CollectionAssert.AreEqual(record.Serialize(), SessionRecord.Deserialize(record.Serialize()).Serialize());
    }

    /// <summary>Rejects invalid elliptic curve and KEM prekey signatures before writing a session.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task BadSignedPreKeySignature(bool kyber)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        var bundle = await bob.BundleAsync();
        byte[] signedSignature = bundle.SignedPreKeySignature.ToArray();
        byte[] kyberSignature = bundle.KyberPreKeySignature.ToArray();
        (kyber ? kyberSignature : signedSignature)[0] ^= 1;
        var bad = new PreKeyBundle(bundle.RegistrationId, bundle.DeviceId, bundle.PreKey, bundle.SignedPreKeyId,
            bundle.SignedPreKey, signedSignature, bundle.KyberPreKeyId, bundle.KyberPreKey, kyberSignature,
            bundle.IdentityKey);
        await AssertErrorAsync(SignalProtocolError.SignatureValidationFailed, () => SessionCipher.InitiateSessionAsync(
            bob.Address, alice.Address, alice.Store, bad, ProtocolTestPeer.Now));
        Assert.IsNull(await alice.Store.LoadSessionAsync(bob.Address));
        Assert.IsNull(await alice.Store.GetIdentityAsync(bob.Address));
    }

    /// <summary>Checks repeated prekey messages, out-of-order delivery and duplicate detection.</summary>
    [TestMethod]
    public async Task RepeatBundleMessage()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        var first = await alice.SendAsync(bob, "first");
        var second = await alice.SendAsync(bob, "second");
        Assert.AreEqual("second", await bob.ReceiveAsync(alice, second));
        Assert.AreEqual("first", await bob.ReceiveAsync(alice, first));
        await AssertErrorAsync(SignalProtocolError.DuplicatedMessage, () => bob.ReceiveAsync(alice, first));

        var changed = ProtocolTestPeer.Rewrap((PreKeySignalMessage)await alice.SendAsync(bob, "third"),
            identity: IdentityKeyPair.Generate().IdentityKey);
        await AssertErrorAsync(SignalProtocolError.InvalidMessage, () => bob.ReceiveAsync(alice, changed));
    }

    /// <summary>Rejects an unauthenticated prekey message without consuming keys or saving identity or session state.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task FailedPreKeyDoesNotUpdateStores(bool archived)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        var valid = (PreKeySignalMessage)await alice.SendAsync(bob, "valid");
        if (archived)
        {
            await bob.ReceiveAsync(alice, valid);
            await bob.ArchiveAsync(alice);
            valid = (PreKeySignalMessage)await alice.SendAsync(bob, "next");
        }

        byte[] bytes = valid.Message.Serialize();
        bytes[^1] ^= 1;
        var invalid = ProtocolTestPeer.Rewrap(valid, inner: SignalMessage.Deserialize(bytes));
        byte[]? before = (await bob.Store.LoadSessionAsync(alice.Address))?.Serialize();
        var identity = await bob.Store.GetIdentityAsync(alice.Address);
        var keys = bob.Store.PreKeyStore.KeyIds.ToArray();
        await AssertErrorAsync(SignalProtocolError.InvalidMessage, () => bob.ReceiveAsync(alice, invalid));
        CollectionAssert.AreEqual(before, (await bob.Store.LoadSessionAsync(alice.Address))?.Serialize());
        Assert.AreEqual(identity, await bob.Store.GetIdentityAsync(alice.Address));
        CollectionAssert.AreEquivalent(keys, bob.Store.PreKeyStore.KeyIds.ToArray());
        Assert.AreEqual(archived ? "next" : "valid", await bob.ReceiveAsync(alice, valid));
    }

    /// <summary>Checks that changing either bound address prevents prekey message authentication.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task PreKeyBindsSenderAndRecipient(bool changeSender)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        var message = await alice.SendAsync(bob, "hello");
        var wrong = new ProtocolAddress(Guid.NewGuid().ToString(), new DeviceId(1));
        await AssertErrorAsync(SignalProtocolError.InvalidMessage, () => SessionCipher.DecryptAsync(message,
            changeSender ? wrong : alice.Address, changeSender ? bob.Address : wrong, bob.Store));
        Assert.AreEqual("hello", await bob.ReceiveAsync(alice, message));
    }

    /// <summary>Checks expiration immediately after the unacknowledged session age limit.</summary>
    [TestMethod]
    public async Task UnacknowledgedSessionsExpire()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        DateTimeOffset boundary = ProtocolTestPeer.Now.AddDays(30);
        Assert.IsInstanceOfType<PreKeySignalMessage>(await alice.SendAsync(bob, "boundary", boundary));
        await AssertErrorAsync(SignalProtocolError.SessionNotFound, () => alice.SendAsync(bob, "late", boundary.AddTicks(1_0000)));
        Assert.IsFalse((await alice.RecordAsync(bob)).HasUsableSenderChain(boundary.AddSeconds(1), SessionUsabilityRequirements.NotStale));
    }

    /// <summary>Checks simultaneous initiations and repeats with optional message loss.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task SimultaneousInitiations(bool reverse, bool loseFirst)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        await bob.InitiateAsync(alice);
        var a1 = await alice.SendAsync(bob, "a1");
        var b1 = await bob.SendAsync(alice, "b1");
        var a2 = await alice.SendAsync(bob, "a2");
        var b2 = await bob.SendAsync(alice, "b2");
        if (!loseFirst && !reverse)
            Assert.AreEqual("a1", await bob.ReceiveAsync(alice, a1));
        if (!loseFirst)
            Assert.AreEqual("b1", await alice.ReceiveAsync(bob, b1));
        if (!loseFirst && reverse)
            Assert.AreEqual("a1", await bob.ReceiveAsync(alice, a1));
        Assert.AreEqual("b2", await alice.ReceiveAsync(bob, b2));
        Assert.AreEqual("a2", await bob.ReceiveAsync(alice, a2));
        CollectionAssert.AreEqual((await alice.RecordAsync(bob)).AliceBaseKey.ToArray(),
            (await bob.RecordAsync(alice)).AliceBaseKey.ToArray());
        Assert.AreEqual("a3", await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "a3")));
        Assert.AreEqual("b3", await alice.ReceiveAsync(bob, await bob.SendAsync(alice, "b3")));
    }

    /// <summary>Checks the receiver jump limit and retention of skipped keys for a self session.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ChainJumpLimit(bool selfSession)
    {
        var ratchet = KeyPair.Generate();
        var state = new SessionStructure { RootKey = ByteString.CopyFrom(new byte[32]) };
        state.ReceiverChains.Add(Ratchet.CreateChain(ratchet.PublicKey, null, new ChainKey(new byte[32], 0)));
        if (!selfSession)
        {
            Assert.AreEqual(SignalProtocolError.InvalidMessage, Assert.ThrowsExactly<SignalProtocolException>(() =>
                DoubleRatchet.Consume(state, ratchet.PublicKey, 25_001, false, null)).Error);
        }
        uint counter = selfSession ? 25_001u : 25_000u;
        Assert.AreEqual(counter, DoubleRatchet.Consume(state, ratchet.PublicKey, counter, selfSession, null).Index);
        Assert.HasCount(2_000, state.ReceiverChains[0].MessageKeys);
        uint oldestRetained = selfSession ? 23_001u : 23_000u;
        Assert.AreEqual(oldestRetained,
            DoubleRatchet.Consume(state, ratchet.PublicKey, oldestRetained, selfSession, null).Index);
        Assert.AreEqual(SignalProtocolError.DuplicatedMessage, Assert.ThrowsExactly<SignalProtocolException>(() =>
            DoubleRatchet.Consume(state, ratchet.PublicKey, oldestRetained - 1, selfSession, null)).Error);
    }

    /// <summary>Reencodes the persisted sender chain after authenticating on an existing receiver chain.</summary>
    [TestMethod]
    public async Task ReceiveCanonicalizesSenderChain()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        Assert.AreEqual("first", await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "first")));
        var record = await bob.RecordAsync(alice);
        var chain = record.Active!.SenderChain;
        ByteString canonicalPublic = chain.SenderRatchetKey;
        ByteString canonicalPrivate = chain.SenderRatchetKeyPrivate;
        var canonicalChainKey = chain.ChainKey.Clone();
        chain.SenderRatchetKey = ByteString.CopyFrom([.. canonicalPublic.Span, 0xab]);
        chain.MessageKeys.Add(new SessionStructure.Types.Chain.Types.MessageKey { Index = 17 });
        await bob.Sessions.StoreSessionAsync(alice.Address, record);
        Assert.AreEqual("second", await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "second")));

        var persisted = (await bob.RecordAsync(alice)).Active!.SenderChain;
        Assert.AreEqual(33, persisted.SenderRatchetKey.Length);
        Assert.AreEqual(canonicalPublic, persisted.SenderRatchetKey);
        Assert.AreEqual(canonicalPrivate, persisted.SenderRatchetKeyPrivate);
        Assert.AreEqual(canonicalChainKey, persisted.ChainKey);
        Assert.HasCount(0, persisted.MessageKeys);
    }

    /// <summary>Checks that a v3 prekey can be parsed and is rejected with a retryable message error.</summary>
    [TestMethod]
    public async Task X3dhPreKeyIsInvalidMessage()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        var valid = (PreKeySignalMessage)await alice.SendAsync(bob, "initial");
        var legacy = PreKeySignalMessage.Create(3, valid.RegistrationId, valid.PreKeyId, valid.SignedPreKeyId,
            null, valid.BaseKey, valid.IdentityKey, valid.Message);
        await AssertErrorAsync(SignalProtocolError.InvalidMessage, () => bob.ReceiveAsync(alice, legacy));
        Assert.IsNull(await bob.Sessions.LoadSessionAsync(alice.Address));
        Assert.AreEqual("initial", await bob.ReceiveAsync(alice, valid));
    }

    /// <summary>Checks that a stored prekey session rejects a different inner version before advancing either ratchet.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ExistingPreKeySessionVersionMismatch(bool archive)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        var initial = (PreKeySignalMessage)await alice.SendAsync(bob, "initial");
        await bob.ReceiveAsync(alice, initial);
        if (archive)
            await bob.ArchiveAsync(alice);
        byte[] serialized = initial.Message.Serialize();
        serialized[0] = (byte)((serialized[0] & 0x0F) | 0x30);
        var invalid = ProtocolTestPeer.Rewrap(initial, inner: SignalMessage.Deserialize(serialized));
        byte[] before = (await bob.RecordAsync(alice)).Serialize();
        await AssertErrorAsync(SignalProtocolError.UnrecognizedMessageVersion, () => bob.ReceiveAsync(alice, invalid));
        CollectionAssert.AreEqual(before, (await bob.RecordAsync(alice)).Serialize());
    }

    /// <summary>Checks that an unauthenticated new base key cannot replace an established session.</summary>
    [TestMethod]
    public async Task PreKeyAuthenticationFailureDoesNotReplaceSession()
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        Assert.AreEqual("initial", await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "initial")));
        var next = (PreKeySignalMessage)await alice.SendAsync(bob, "next");
        var malformed = PreKeySignalMessage.Create(next.MessageVersion, next.RegistrationId, null, next.SignedPreKeyId,
            new KyberPayload(next.KyberPreKeyId!.Value, next.KyberCiphertext!.Value.Span),
            KeyPair.Generate().PublicKey, next.IdentityKey, next.Message);
        byte[] before = (await bob.RecordAsync(alice)).Serialize();
        await AssertErrorAsync(SignalProtocolError.InvalidMessage, () => bob.ReceiveAsync(alice, malformed));
        CollectionAssert.AreEqual(before, (await bob.RecordAsync(alice)).Serialize());
        Assert.AreEqual("next", await bob.ReceiveAsync(alice, next));
    }

    /// <summary>Exercises the upstream long-session schedules with dropped and delayed deliveries.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task LongerSessions(int seed)
    {
        await RunLongSessionAsync(new Random(seed), [0, 1, 2, 3]);
        await RunLongSessionAsync(new Random(seed), [0, 0, 1, 2, 2, 3]);
        await RunLongSessionAsync(new Random(seed), [0, 0, 1, 2, 3, 3]);
    }

    /// <summary>Checks the PQXDH and SPQR session usability flags independently.</summary>
    [TestMethod]
    public void LegacySessionUsability()
    {
        var record = new SessionRecord { Active = new SessionStructure { SenderChain = new(), SessionVersion = 3 } };
        var now = ProtocolTestPeer.Now;
        Assert.IsTrue(record.HasUsableSenderChain(now, SessionUsabilityRequirements.NotStale));
        Assert.IsFalse(record.HasUsableSenderChain(now, SessionUsabilityRequirements.EstablishedWithPqxdh));
        Assert.IsFalse(record.HasUsableSenderChain(now, SessionUsabilityRequirements.Spqr));
        record.Active.SessionVersion = 4;
        Assert.IsTrue(record.HasUsableSenderChain(now, SessionUsabilityRequirements.EstablishedWithPqxdh));
        Assert.IsFalse(record.HasUsableSenderChain(now, SessionUsabilityRequirements.Spqr));
    }

    private static async Task RunLongSessionAsync(Random random, int[] actions)
    {
        var alice = new ProtocolTestPeer();
        var bob = new ProtocolTestPeer();
        await alice.InitiateAsync(bob);
        Assert.AreEqual("establish1", await bob.ReceiveAsync(alice, await alice.SendAsync(bob, "establish1")));
        Assert.AreEqual("establish2", await alice.ReceiveAsync(bob, await bob.SendAsync(alice, "establish2")));
        List<(CiphertextMessage Message, bool Reordered, string Text)> toAlice = [];
        List<(CiphertextMessage Message, bool Reordered, string Text)> toBob = [];

        for (int step = 0; step < 1000; step++)
        {
            bool toFirst = random.Next(2) == 0;
            var queue = toFirst ? toAlice : toBob;
            var sender = toFirst ? bob : alice;
            var recipient = toFirst ? alice : bob;
            switch (actions[random.Next(actions.Length)])
            {
                case 0:
                    string message = $"message {step}";
                    queue.Add((await sender.SendAsync(recipient, message), false, message));
                    break;
                case 1 when queue.Count > 0:
                    var item = queue[0];
                    queue.RemoveAt(0);
                    Assert.AreEqual(item.Text, await recipient.ReceiveAsync(sender, item.Message));
                    break;
                case 2 when queue.Count > 0:
                    queue.RemoveAt(0);
                    break;
                case 3 when queue.Count > 1:
                    int other = 1 + random.Next(30) % (queue.Count - 1);
                    if (!queue[0].Reordered && !queue[other].Reordered)
                    {
                        var first = queue[0];
                        var delayed = queue[other];
                        queue[0] = (delayed.Message, true, delayed.Text);
                        queue[other] = (first.Message, true, first.Text);
                    }
                    break;
            }
        }
    }

    internal static async Task AssertErrorAsync(SignalProtocolError error, Func<Task> operation) =>
        Assert.AreEqual(error, (await Assert.ThrowsExactlyAsync<SignalProtocolException>(operation)).Error);
}
