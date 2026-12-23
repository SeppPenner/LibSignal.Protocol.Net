// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/tests/groups.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol.Proto.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Verifies sender key exchange, bounded ratchets and failure paths.</summary>
[TestClass]
public sealed class GroupTests
{
    private static readonly ProtocolAddress Sender = new("+14159999111", new DeviceId(1));
    private static readonly Guid Distribution = Guid.Parse("d1d1d1d1-7000-11eb-b32a-33b8a8a487a6");

    /// <summary>Checks that encrypt and decrypt require sender key state.</summary>
    [TestMethod]
    public async Task NoSenderKeyState()
    {
        var sender = new InMemorySenderKeyStore();
        var receiver = new InMemorySenderKeyStore();
        var bytes = "space camp?"u8.ToArray();
        await SessionTests.AssertErrorAsync(SignalProtocolError.NoSenderKeyState,
            () => GroupCipher.EncryptAsync(sender, Sender, Distribution, bytes));
        await GroupCipher.CreateDistributionAsync(Sender, Distribution, sender);
        var message = await GroupCipher.EncryptAsync(sender, Sender, Distribution, bytes);
        await SessionTests.AssertErrorAsync(SignalProtocolError.NoSenderKeyState,
            () => GroupCipher.DecryptAsync(message.Serialize(), receiver, Sender));
    }

    /// <summary>Encrypts and decrypts a short or large group message.</summary>
    [TestMethod]
    [DataRow(11)]
    [DataRow(1_048_576)]
    public async Task EncryptDecrypt(int size)
    {
        var (sender, receiver) = await CreateStoresAsync();
        byte[] bytes = size == 11 ? "space camp?"u8.ToArray() : RandomNumberGenerator.GetBytes(size);
        var message = await GroupCipher.EncryptAsync(sender, Sender, Distribution, bytes);
        CollectionAssert.AreEqual(bytes, await GroupCipher.DecryptAsync(message.Serialize(), receiver, Sender));
    }

    /// <summary>Checks ratchet advancement, out-of-order delivery, reprocessing and late joins.</summary>
    [TestMethod]
    public async Task RatchetAndLateJoin()
    {
        var (sender, receiver) = await CreateStoresAsync();
        byte[] first = "first"u8.ToArray();
        byte[] second = "second"u8.ToArray();
        var a = await GroupCipher.EncryptAsync(sender, Sender, Distribution, first);
        var b = await GroupCipher.EncryptAsync(sender, Sender, Distribution, second);
        CollectionAssert.AreEqual(second, await GroupCipher.DecryptAsync(b.Serialize(), receiver, Sender));

        var laterDistribution = await GroupCipher.CreateDistributionAsync(Sender, Distribution, sender);
        await GroupCipher.ProcessDistributionAsync(Sender, laterDistribution, receiver);
        CollectionAssert.AreEqual(first, await GroupCipher.DecryptAsync(a.Serialize(), receiver, Sender));
        await SessionTests.AssertErrorAsync(SignalProtocolError.DuplicatedMessage,
            () => GroupCipher.DecryptAsync(a.Serialize(), receiver, Sender));

        var late = new InMemorySenderKeyStore();
        await GroupCipher.ProcessDistributionAsync(Sender, laterDistribution, late);
        await SessionTests.AssertErrorAsync(SignalProtocolError.DuplicatedMessage,
            () => GroupCipher.DecryptAsync(a.Serialize(), late, Sender));
        var afterJoin = await GroupCipher.EncryptAsync(sender, Sender, Distribution, first);
        CollectionAssert.AreEqual(first, await GroupCipher.DecryptAsync(afterJoin.Serialize(), late, Sender));
    }

    /// <summary>Checks that a failed signature leaves the receiver state untouched.</summary>
    [TestMethod]
    public async Task SignatureValidationError()
    {
        var (sender, receiver) = await CreateStoresAsync();
        byte[] plaintext = "sign me"u8.ToArray();
        var message = await GroupCipher.EncryptAsync(sender, Sender, Distribution, plaintext);
        byte[] corrupted = message.Serialize();
        corrupted[^64] ^= 0x80;
        await SessionTests.AssertErrorAsync(SignalProtocolError.SignatureValidationFailed,
            () => GroupCipher.DecryptAsync(corrupted, receiver, Sender));
        CollectionAssert.AreEqual(plaintext, await GroupCipher.DecryptAsync(message.Serialize(), receiver, Sender));
    }

    /// <summary>Checks forward jump and retained message key limits.</summary>
    [TestMethod]
    public void KeyLimits()
    {
        var record = new SenderKeyRecord();
        var pair = KeyPair.Generate();
        SenderKeys.Add(record, 3, 10, 0, new byte[32], pair.PublicKey, pair.PrivateKey);
        SenderKeyStateStructure chain = SenderKeys.Find(record, 10)!;
        Assert.AreEqual(SignalProtocolError.InvalidMessage,
            Assert.ThrowsExactly<SignalProtocolException>(() =>
                SenderKeys.Consume(chain, chain.SenderChainKey, ProtocolLimits.MaxForwardJumps + 1)).Error);
        SenderKeys.Consume(chain, chain.SenderChainKey, ProtocolLimits.MaxMessageKeys + 1);
        Assert.HasCount(ProtocolLimits.MaxMessageKeys, chain.SenderMessageKeys);
        Assert.AreEqual(SignalProtocolError.DuplicatedMessage,
            Assert.ThrowsExactly<SignalProtocolException>(() => SenderKeys.Consume(chain, chain.SenderChainKey, 0)).Error);
        Assert.AreEqual(1u, SenderKeys.Consume(chain, chain.SenderChainKey, 1).Iteration);
    }

    private static async Task<(InMemorySenderKeyStore Sender, InMemorySenderKeyStore Receiver)> CreateStoresAsync()
    {
        var sender = new InMemorySenderKeyStore();
        var receiver = new InMemorySenderKeyStore();
        var message = await GroupCipher.CreateDistributionAsync(Sender, Distribution, sender);
        await GroupCipher.ProcessDistributionAsync(Sender, SenderKeyDistributionMessage.Deserialize(message.Serialize()), receiver);
        return (sender, receiver);
    }
}
