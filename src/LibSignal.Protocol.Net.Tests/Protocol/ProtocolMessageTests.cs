// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/protocol.rs, identity_key.rs and sender_keys.rs (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies message formats, alternate identities and sender record updates.</summary>
[TestClass]
public sealed class ProtocolMessageTests
{
    /// <summary>Checks MACs with absent addresses, matching addresses and mismatched addresses.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void SignalMacWithAddresses(bool includeAddresses)
    {
        var sender = new ProtocolTestPeer();
        var receiver = new ProtocolTestPeer();
        var wrong = new ProtocolAddress(Guid.NewGuid().ToString(), new DeviceId(1));
        byte[] key = new byte[32];
        var message = SignalMessage.Create(4, key, includeAddresses ? (sender.Address, receiver.Address) : null,
            sender.Identity.PublicKey, 5, 3, "ciphertext"u8, sender.Identity.IdentityKey, receiver.Identity.IdentityKey, [0x05]);
        var read = SignalMessage.Deserialize(message.Serialize());
        Assert.AreEqual(5u, read.Counter);
        Assert.AreEqual(3u, read.PreviousCounter);
        Assert.AreEqual(sender.Identity.PublicKey, read.SenderRatchetKey);
        CollectionAssert.AreEqual(new byte[] { 0x05 }, read.PqRatchet.ToArray());
        Assert.IsTrue(read.VerifyMacWithAddresses(sender.Address, receiver.Address, sender.Identity.IdentityKey,
            receiver.Identity.IdentityKey, key));
        Assert.AreEqual(!includeAddresses, read.VerifyMacWithAddresses(wrong, receiver.Address, sender.Identity.IdentityKey,
            receiver.Identity.IdentityKey, key));
        Assert.AreEqual(!includeAddresses, read.VerifyMacWithAddresses(sender.Address, wrong, sender.Identity.IdentityKey,
            receiver.Identity.IdentityKey, key));
    }

    /// <summary>Checks that reports for plaintext are rejected and group reports omit the ratchet key.</summary>
    [TestMethod]
    public void DecryptionErrorReports()
    {
        Timestamp timestamp = new(7);
        Assert.AreEqual(SignalProtocolError.InvalidArgument, Assert.ThrowsExactly<SignalProtocolException>(() =>
            DecryptionErrorMessage.ForOriginal([], CiphertextMessageType.Plaintext, timestamp, 2)).Error);
        var report = DecryptionErrorMessage.ForOriginal([], CiphertextMessageType.SenderKey, timestamp, 2);
        Assert.IsNull(report.RatchetKey);
        var content = PlaintextContent.Deserialize(PlaintextContent.FromDecryptionError(report).Serialize());
        var recovered = PlaintextContent.ExtractDecryptionError(content.Body.Span);
        Assert.AreEqual(timestamp, recovered.Timestamp);
        Assert.AreEqual(2u, recovered.DeviceId);
        CollectionAssert.AreEqual(report.Serialize(), recovered.Serialize());
    }

    /// <summary>Distinguishes an absent report from malformed content and an absent padding boundary.</summary>
    [TestMethod]
    [DataRow("80", SignalProtocolError.InvalidArgument)]
    [DataRow("ff80", SignalProtocolError.InvalidProtobufEncoding)]
    [DataRow("0a00", SignalProtocolError.InvalidProtobufEncoding)]
    public void InvalidDecryptionErrorContent(string body, SignalProtocolError expected) =>
        Assert.AreEqual(expected, Assert.ThrowsExactly<SignalProtocolException>(() =>
            PlaintextContent.ExtractDecryptionError(Convert.FromHexString(body))).Error);

    /// <summary>Checks identity storage round trips and alternate-identity domain separation.</summary>
    [TestMethod]
    public void AlternateIdentitySigning()
    {
        var trusted = IdentityKeyPair.Generate();
        var alternate = IdentityKeyPair.Generate();
        var read = IdentityKeyPair.Deserialize(trusted.Serialize());
        CollectionAssert.AreEqual(trusted.Serialize(), read.Serialize());
        byte[] signature = read.SignAlternateIdentity(alternate.IdentityKey);
        Assert.IsTrue(read.IdentityKey.VerifyAlternateIdentity(alternate.IdentityKey, signature));
        Assert.IsFalse(read.PublicKey.VerifySignature(alternate.IdentityKey.Serialize(), signature));
        Assert.IsFalse(alternate.IdentityKey.VerifyAlternateIdentity(read.IdentityKey, signature));
        signature[0] ^= 1;
        Assert.IsFalse(read.IdentityKey.VerifyAlternateIdentity(alternate.IdentityKey, signature));
    }

    /// <summary>Checks sender key ordering, duplicate distributions, chain collisions and state eviction.</summary>
    [TestMethod]
    public void SenderKeyRecordStateOrdering()
    {
        var record = new SenderKeyRecord();
        var key = KeyPair.Generate();
        var replacement = KeyPair.Generate();
        for (uint id = 0; id <= ProtocolLimits.MaxSenderKeyStates; id++)
            SenderKeys.Add(record, 3, id, id, [0], key.PublicKey, null);
        Assert.IsNull(SenderKeys.Find(record, 0));
        Assert.HasCount(ProtocolLimits.MaxSenderKeyStates, record.Structure.SenderKeyStates);
        SenderKeys.Add(record, 3, 1, 200, [0], key.PublicKey, null);
        Assert.AreEqual(1u, record.Structure.SenderKeyStates[0].SenderChainKey.Iteration);
        SenderKeys.Add(record, 3, 1, 201, [0], replacement.PublicKey, null);
        Assert.AreEqual(201u, record.Structure.SenderKeyStates[0].SenderChainKey.Iteration);
        CollectionAssert.AreEqual(replacement.PublicKey.Serialize(), record.Structure.SenderKeyStates[0].SenderSigningKey.Public.ToByteArray());
        CollectionAssert.AreEqual(record.Serialize(), SenderKeyRecord.Deserialize(record.Serialize()).Serialize());

        var final = new SenderKeyStateStructure.Types.SenderChainKey { Iteration = uint.MaxValue };
        Assert.AreEqual(SignalProtocolError.InvalidState, Assert.ThrowsExactly<SignalProtocolException>(() =>
            SenderKeys.Advance(final)).Error);
    }
}
