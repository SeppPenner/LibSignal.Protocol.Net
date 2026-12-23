// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/tests/ratchet.rs and rust/protocol/src/ratchet/keys.rs (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies key derivation and PQXDH ratchet initialization.</summary>
[TestClass]
public sealed class RatchetTests
{
    /// <summary>Checks the receiver's initial chain matches the sender's chain.</summary>
    [TestMethod]
    public void AgreeOnChainKeys()
    {
        var (initiator, recipient, ratchet) = CreateParameters();
        var bob = Ratchet.InitializeRecipient(recipient, ratchet);
        Assert.AreEqual(4u, initiator.SessionVersion);
        Assert.AreEqual(4u, bob.SessionVersion);
        CollectionAssert.AreEqual(bob.GetSenderChainKeyBytes(), initiator.GetReceiverChainKeyBytes(ratchet.PublicKey));
    }

    /// <summary>Checks that a recipient rejects a base key with its high bit set or a low-order coordinate.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void RejectsNonCanonicalBaseKey(bool highBit)
    {
        var (_, recipient, ratchet) = CreateParameters();
        byte[] raw = recipient.TheirEphemeralKey.GetPublicKeyBytes();
        if (highBit)
            raw[31] |= 0x80;
        else
            Array.Clear(raw);
        recipient = recipient with { TheirEphemeralKey = PublicKey.FromDjbPublicKeyBytes(raw) };
        Assert.AreEqual(SignalProtocolError.InvalidMessage,
            Assert.ThrowsExactly<SignalProtocolException>(() => Ratchet.InitializeRecipient(recipient, ratchet)).Error);
    }

    /// <summary>Checks chain, cipher and MAC keys against the upstream fixed vector.</summary>
    [TestMethod]
    public void ChainKeyDerivation()
    {
        var key = new ChainKey(Convert.FromHexString("8AB72D6F4CC5AC0D387EAF463378DDB28EDD07385B1CB01250C715982E7AD48F"), 0);
        var message = MessageKeys.Generate(key.CreateMessageKey(), null);
        CollectionAssert.AreEqual(Convert.FromHexString("BF51E9D75E0E31031051F82A2491FFC084FA298B7793BD9DB620056FEBF45217"),
            message.CipherKey);
        CollectionAssert.AreEqual(Convert.FromHexString("C6C77D6A73A354337A56435E34607DFE48E3ACE14E77314DC6ABC172E7A7030B"),
            message.MacKey);
        var next = key.Advance();
        Assert.AreEqual(0u, key.CreateMessageKey().Index);
        Assert.AreEqual(1u, next.CreateMessageKey().Index);
        CollectionAssert.AreEqual(Convert.FromHexString("28E8F8FEE54B801EEF7C5CFB2F17F32C7B334485BBB70FAC6EC10342A246D15D"), next.Key);
    }

    private static (SessionRecord Initiator, RecipientParameters Recipient, KeyPair Ratchet) CreateParameters()
    {
        var alice = IdentityKeyPair.Generate();
        var bob = IdentityKeyPair.Generate();
        var aliceBase = KeyPair.Generate();
        var bobRatchet = KeyPair.Generate();
        var bobSigned = KeyPair.Generate();
        var bobKyber = KemKeyPair.Generate(KemKeyType.Kyber1024);
        var initiator = Ratchet.InitializeInitiator(new InitiatorParameters(alice, aliceBase, bob.IdentityKey,
            bobSigned.PublicKey, bobRatchet.PublicKey, bobKyber.PublicKey, false));
        var recipient = new RecipientParameters(bob, bobSigned, null, bobKyber, alice.IdentityKey, aliceBase.PublicKey,
            initiator.KyberCiphertext!.Value, false);
        return (initiator, recipient, bobRatchet);
    }
}
