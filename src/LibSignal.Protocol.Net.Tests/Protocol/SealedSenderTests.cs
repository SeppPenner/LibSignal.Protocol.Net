// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs, rust/protocol/tests/sealed_sender.rs and rust/protocol/tests/groups.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Protocol.Proto.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Envelope = LibSignal.Protocol.Proto.SealedSender.UnidentifiedSenderMessage;
using static LibSignal.Protocol.Net.Tests.Protocol.SessionTests;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Exercises the sealed sender envelopes, addressing rules and delivery paths.</summary>
[TestClass]
public sealed class SealedSenderTests
{
    private static readonly Timestamp Expiration = new(1605722925);
    private const string SenderE164 = "+14155550123";
    private static readonly byte[] Message = "this is a binary message"u8.ToArray();

    /// <summary>Verifies v1 ephemeral and static derivation from both sides of the key agreement.</summary>
    [TestMethod]
    public void V1AgreementAndAuthentication()
    {
        var sender = IdentityKeyPair.Generate();
        var recipient = IdentityKeyPair.Generate();
        var recipientKeys = new KeyPair(recipient.PublicKey, recipient.PrivateKey);
        var ephemeral = KeyPair.Generate();
        byte[] sending = new byte[96];
        byte[] receiving = new byte[96];
        SealedSenderV1.DeriveEphemeralKeys(ephemeral, recipient.PublicKey, receiving: false, sending);
        SealedSenderV1.DeriveEphemeralKeys(recipientKeys, ephemeral.PublicKey, receiving: true, receiving);
        CollectionAssert.AreEqual(sending, receiving);

        byte[] encryptedStatic = Aes256CtrHmacSha256.Encrypt(sender.PublicKey.Serialize(),
            sending.AsSpan(32, 32), sending.AsSpan(64));
        byte[] staticKey = Aes256CtrHmacSha256.Decrypt(encryptedStatic, receiving.AsSpan(32, 32), receiving.AsSpan(64));
        CollectionAssert.AreEqual(sender.PublicKey.Serialize(), staticKey);
        SealedSenderV1.DeriveStaticKeys(sender, recipient.PublicKey, sending.AsSpan(0, 32), encryptedStatic, sending);
        SealedSenderV1.DeriveStaticKeys(recipient, PublicKey.Deserialize(staticKey), receiving.AsSpan(0, 32),
            encryptedStatic, receiving);
        CollectionAssert.AreEqual(sending, receiving);
        byte[] encrypted = Aes256CtrHmacSha256.Encrypt(Message, sending.AsSpan(32, 32), sending.AsSpan(64));
        CollectionAssert.AreEqual(Message, Aes256CtrHmacSha256.Decrypt(encrypted, receiving.AsSpan(32, 32), receiving.AsSpan(64)));
    }

    /// <summary>Verifies v2 message key recovery and authentication in both directions.</summary>
    [TestMethod]
    public void V2AgreementAndAuthentication()
    {
        var sender = IdentityKeyPair.Generate();
        var recipient = IdentityKeyPair.Generate();
        var recipientKeys = new KeyPair(recipient.PublicKey, recipient.PrivateKey);
        byte[] messageKey = RandomNumberGenerator.GetBytes(32);
        var ephemeral = SealedSenderV2.DeriveEphemeralKey(messageKey);
        byte[] encrypted = new byte[32];
        byte[] recovered = new byte[32];
        SealedSenderV2.AgreementXor(ephemeral, recipient.PublicKey, receiving: false, messageKey, encrypted);
        SealedSenderV2.AgreementXor(recipientKeys, ephemeral.PublicKey, receiving: true, encrypted, recovered);
        CollectionAssert.AreEqual(messageKey, recovered);
        byte[] senderTag = new byte[16];
        byte[] recipientTag = new byte[16];
        SealedSenderV2.ComputeAuthenticationTag(sender, recipient.PublicKey, receiving: false, ephemeral.PublicKey,
            encrypted, senderTag);
        SealedSenderV2.ComputeAuthenticationTag(recipient, sender.PublicKey, receiving: true, ephemeral.PublicKey,
            encrypted, recipientTag);
        CollectionAssert.AreEqual(senderTag, recipientTag);
    }

    /// <summary>Delivers a session message with v1 or v2 after rejecting expiration, wrong roots and self-sends.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task SealedSessionMessage(bool v2)
    {
        var sender = new ProtocolTestPeer();
        var recipient = new ProtocolTestPeer();
        await sender.InitiateAsync(recipient);
        var (root, certificate) = Issue(sender);
        byte[] ciphertext;
        if (v2)
        {
            var message = await SessionCipher.EncryptAsync(Message, recipient.Address, sender.Address, sender.Store, ProtocolTestPeer.Now);
            var content = UnidentifiedSenderMessageContent.Create(message, certificate);
            byte[] sent = await SealedSender.EncryptMultiRecipientAsync([recipient.Address], [await sender.RecordAsync(recipient)],
                [], content, sender.Store);
            var parsed = SealedSenderV2SentMessage.Parse(sent);
            var service = ServiceId.Parse(recipient.Address.Name)!.Value;
            ciphertext = parsed.GetReceivedMessage(parsed.Recipients[service]);
            Assert.AreEqual((byte)0x22, ciphertext[0]);
            byte[] legacy = [0x22, sent[1], .. sent.AsSpan(3)];
            var legacyParsed = SealedSenderV2SentMessage.Parse(legacy);
            CollectionAssert.AreEqual(ciphertext, legacyParsed.GetReceivedMessage(legacyParsed.Recipients[service]));
        }
        else
        {
            ciphertext = await SealedSender.EncryptAsync(recipient.Address, certificate, Message, sender.Store, ProtocolTestPeer.Now);
            Assert.AreEqual((byte)0x11, ciphertext[0]);
            byte[] legacy = [0x01, .. ciphertext.AsSpan(1)];
            var opened = await SealedSender.DecryptToUsmcAsync(legacy, recipient.Store);
            CollectionAssert.AreEqual(certificate.Serialize(), opened.SenderCertificate.Serialize());
        }

        await AssertErrorAsync(SignalProtocolError.InvalidSealedSenderMessage, () => SealedSender.DecryptAsync(
            ciphertext, root, Expiration.AddMilliseconds(11), null, recipient.Address, recipient.Store));
        await AssertErrorAsync(SignalProtocolError.InvalidSealedSenderMessage, () => SealedSender.DecryptAsync(
            ciphertext, KeyPair.Generate().PublicKey, Expiration, null, recipient.Address, recipient.Store));
        await AssertErrorAsync(SignalProtocolError.SealedSenderSelfSend, () => SealedSender.DecryptAsync(
            ciphertext, root, Expiration, null, sender.Address, recipient.Store));
        await AssertErrorAsync(SignalProtocolError.SealedSenderSelfSend, () => SealedSender.DecryptAsync(
            ciphertext, root, Expiration, SenderE164,
            new ProtocolAddress(recipient.Address.Name, sender.Address.DeviceId), recipient.Store));
        Assert.IsNull(await recipient.Store.LoadSessionAsync(sender.Address));
        Assert.HasCount(1, recipient.Store.PreKeyStore.KeyIds);
        var result = await SealedSender.DecryptAsync(ciphertext, root, Expiration, null, recipient.Address, recipient.Store);
        CollectionAssert.AreEqual(Message, result.Message);
        Assert.AreEqual(sender.Address.Name, result.SenderUuid);
        Assert.AreEqual(SenderE164, result.SenderE164);
        Assert.AreEqual(sender.Address.DeviceId, result.DeviceId);
    }

    /// <summary>Round-trips sender-key and decryption-error messages through v1 and dispatches their content separately.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task V1NonSessionContent(bool decryptionError)
    {
        var sender = new ProtocolTestPeer();
        var recipient = new ProtocolTestPeer();
        await sender.InitiateAsync(recipient);
        var (root, certificate) = Issue(sender);
        var id = Guid.NewGuid();
        var distribution = await GroupCipher.CreateDistributionAsync(sender.Address, id, sender.Store);
        await GroupCipher.ProcessDistributionAsync(sender.Address, distribution, recipient.Store);
        CiphertextMessage inner;
        PublicKey? originalRatchet = null;
        var timestamp = new Timestamp(123456);
        if (decryptionError)
        {
            var original = (PreKeySignalMessage)await sender.SendAsync(recipient, "original");
            originalRatchet = original.Message.SenderRatchetKey;
            inner = PlaintextContent.FromDecryptionError(DecryptionErrorMessage.ForOriginal(original.Serialize(),
                original.MessageType, timestamp, 5));
        }
        else
        {
            inner = await GroupCipher.EncryptAsync(sender.Store, sender.Address, id, Message);
        }

        var content = UnidentifiedSenderMessageContent.Create(inner, certificate);
        byte[] ciphertext = await SealedSender.EncryptFromUsmcAsync(recipient.Address, content, sender.Store);
        await AssertErrorAsync(SignalProtocolError.InvalidMessage,
            () => SealedSender.DecryptAsync(ciphertext, root, Expiration, null, recipient.Address, recipient.Store));
        var opened = await SealedSender.DecryptToUsmcAsync(ciphertext, recipient.Store);
        Assert.AreEqual(inner.MessageType, opened.MessageType);
        if (decryptionError)
        {
            var plain = PlaintextContent.Deserialize(opened.GetContents());
            var error = PlaintextContent.ExtractDecryptionError(plain.Body.Span);
            Assert.AreEqual(originalRatchet, error.RatchetKey);
            Assert.AreEqual(timestamp, error.Timestamp);
            Assert.AreEqual(5u, error.DeviceId);
        }
        else
        {
            CollectionAssert.AreEqual(Message, await GroupCipher.DecryptAsync(opened.GetContents(), recipient.Store, sender.Address));
        }
    }

    /// <summary>Fans out sealed sender-key content to accounts with linked devices and optional exclusions.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task V2Group(bool linkedDevice, bool withExclusions)
    {
        var sender = new ProtocolTestPeer();
        var first = new ProtocolTestPeer();
        var second = new ProtocolTestPeer(new Pni(Guid.NewGuid()).ToServiceId().ToProtocolAddress(new DeviceId(23)));
        var linked = new ProtocolTestPeer(new ProtocolAddress(second.Address.Name, new DeviceId(24)), second.Identity);
        ProtocolTestPeer[] recipients = linkedDevice ? [first, second, linked] : [first, second];
        var (root, certificate) = Issue(sender);
        var id = Guid.NewGuid();
        var distribution = await GroupCipher.CreateDistributionAsync(sender.Address, id, sender.Store);
        foreach (var recipient in recipients)
        {
            await sender.InitiateAsync(recipient);
            await GroupCipher.ProcessDistributionAsync(sender.Address, distribution, recipient.Store);
        }
        var message = await GroupCipher.EncryptAsync(sender.Store, sender.Address, id, Message);
        var content = UnidentifiedSenderMessageContent.Create(message, certificate, ContentHint.Implicit, [42]);
        var addresses = recipients.Select(r => r.Address).ToArray();
        ServiceId[] excluded = withExclusions
            ? [new Aci(Guid.NewGuid()).ToServiceId(), new Pni(Guid.NewGuid()).ToServiceId()]
            : [];
        byte[] sent = await SealedSender.EncryptMultiRecipientAsync(addresses,
            sender.Store.SessionStore.LoadExistingSessions(addresses), excluded, content, sender.Store);
        var parsed = SealedSenderV2SentMessage.Parse(sent);
        Assert.AreEqual((byte)0x23, parsed.Version);
        var serviceIds = addresses.Select(a => ServiceId.Parse(a.Name)!.Value).Distinct();
        CollectionAssert.AreEqual(serviceIds.Concat(excluded).ToArray(), parsed.Recipients.Keys.ToArray());
        CollectionAssert.AreEqual(sent[parsed.SharedBytesOffset..], parsed.SharedBytes.ToArray());
        foreach (var recipient in recipients)
        {
            ServiceId service = ServiceId.Parse(recipient.Address.Name)!.Value;
            var entry = parsed.Recipients[service];
            var expectedDevices = recipients.Where(r => r.Address.Name == recipient.Address.Name)
                .Select(r => new SealedSenderV2Device(r.Address.DeviceId, 113)).ToArray();
            CollectionAssert.AreEqual(expectedDevices, entry.Devices.ToArray());
            byte[] delivered = parsed.GetReceivedMessage(entry);
            Assert.AreEqual((byte)0x22, delivered[0]);
            CollectionAssert.AreEqual(sent[parsed.GetRecipientKeyMaterialRange(entry)], delivered[1..49]);
            var opened = await SealedSender.DecryptToUsmcAsync(delivered, recipient.Store);
            Assert.AreEqual(CiphertextMessageType.SenderKey, opened.MessageType);
            Assert.IsTrue(opened.SenderCertificate.Validate(root, Expiration));
            Assert.AreEqual(sender.Address.Name, opened.SenderCertificate.SenderUuid);
            Assert.AreEqual(SenderE164, opened.SenderCertificate.SenderE164);
            Assert.AreEqual(sender.Address.DeviceId, opened.SenderCertificate.SenderDeviceId);
            Assert.AreEqual(ContentHint.Implicit, opened.ContentHint);
            CollectionAssert.AreEqual(new byte[] { 42 }, opened.GetGroupId());
            CollectionAssert.AreEqual(content.Serialize(), opened.Serialize());
            CollectionAssert.AreEqual(Message, await GroupCipher.DecryptAsync(opened.GetContents(), recipient.Store, sender.Address));
        }
        foreach (ServiceId service in excluded)
        {
            Assert.IsEmpty(parsed.Recipients[service].Devices);
            Assert.AreEqual(0..0, parsed.GetRecipientKeyMaterialRange(parsed.Recipients[service]));
        }
    }

    /// <summary>Preserves the original device order when the same account appears in multiple recipient entries.</summary>
    [TestMethod]
    public async Task V2RepeatedRecipients()
    {
        var sender = new ProtocolTestPeer();
        var first = new ProtocolTestPeer();
        var second = new ProtocolTestPeer();
        var linked = new ProtocolTestPeer(new ProtocolAddress(first.Address.Name, new DeviceId(24)), first.Identity);
        foreach (var peer in new[] { first, second, linked })
            await sender.InitiateAsync(peer);
        var (_, certificate) = Issue(sender);
        var content = UnidentifiedSenderMessageContent.Create(CiphertextMessageType.SenderKey, certificate, [], ContentHint.Implicit, []);
        Assert.IsNotNull(content.GetGroupId());
        Assert.IsNull(UnidentifiedSenderMessageContent.Deserialize(content.Serialize()).GetGroupId());
        ProtocolAddress[] destinations = [first.Address, second.Address, linked.Address, first.Address];
        byte[] sent = await SealedSender.EncryptMultiRecipientAsync(destinations,
            sender.Store.SessionStore.LoadExistingSessions(destinations), [], content, sender.Store);
        Assert.AreEqual((byte)3, sent[1]);
        var parsed = SealedSenderV2SentMessage.Parse(sent);
        Assert.HasCount(2, parsed.Recipients);
        var entry = parsed.Recipients[ServiceId.Parse(first.Address.Name)!.Value];
        CollectionAssert.AreEqual(new[] { first.Address.DeviceId, linked.Address.DeviceId, first.Address.DeviceId },
            entry.Devices.Select(x => x.DeviceId).ToArray());
        Assert.AreEqual(22, parsed.GetRecipientKeyMaterialRange(entry).Start.Value);
        var opened = await SealedSender.DecryptToUsmcAsync(parsed.GetReceivedMessage(entry), linked.Store);
        CollectionAssert.AreEqual(content.Serialize(), opened.Serialize());
    }

    /// <summary>Rejects missing, archived and misaligned sessions and invalid destination identifiers.</summary>
    [TestMethod]
    public async Task DestinationErrors()
    {
        var sender = new ProtocolTestPeer();
        var recipient = new ProtocolTestPeer();
        var (_, certificate) = Issue(sender);
        var content = UnidentifiedSenderMessageContent.Create(CiphertextMessageType.SenderKey, certificate, []);
        await AssertErrorAsync(SignalProtocolError.SessionNotFound,
            () => SealedSender.EncryptFromUsmcAsync(recipient.Address, content, sender.Store));
        await AssertErrorAsync(SignalProtocolError.InvalidArgument,
            () => SealedSender.EncryptMultiRecipientAsync([recipient.Address], [], [], content, sender.Store));
        await AssertErrorAsync(SignalProtocolError.SessionNotFound,
            () => SealedSender.EncryptMultiRecipientAsync([recipient.Address], [new SessionRecord()], [], content, sender.Store));
        await sender.InitiateAsync(recipient);
        var active = await sender.RecordAsync(recipient);
        var invalid = SessionRecord.Deserialize(active.Serialize());
        invalid.Active!.RemoteRegistrationId = 0x4000;
        await AssertErrorAsync(SignalProtocolError.InvalidRegistrationId,
            () => SealedSender.EncryptMultiRecipientAsync([recipient.Address], [invalid], [], content, sender.Store));
        var otherAddress = new ProtocolAddress("+14155550199", new DeviceId(1));
        await sender.Store.SaveIdentityAsync(otherAddress, recipient.Identity.IdentityKey);
        await AssertErrorAsync(SignalProtocolError.InvalidArgument,
            () => SealedSender.EncryptMultiRecipientAsync([otherAddress], [active], [], content, sender.Store));
        active.ArchiveCurrentState();
        await AssertErrorAsync(SignalProtocolError.InvalidState,
            () => SealedSender.EncryptMultiRecipientAsync([recipient.Address], [active], [], content, sender.Store));
    }

    /// <summary>Rejects a recipient encoded as both included and excluded or as excluded twice.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RedundantEmptyDevices(bool includeRecipient)
    {
        var sender = new ProtocolTestPeer();
        var recipient = new ProtocolTestPeer();
        await sender.InitiateAsync(recipient);
        ServiceId service = ServiceId.Parse(recipient.Address.Name)!.Value;
        var (_, certificate) = Issue(sender);
        var content = UnidentifiedSenderMessageContent.Create(CiphertextMessageType.SenderKey, certificate, [], ContentHint.Implicit, [42]);
        byte[] bytes = await SealedSender.EncryptMultiRecipientAsync(includeRecipient ? [recipient.Address] : [],
            includeRecipient ? [await sender.RecordAsync(recipient)] : [], includeRecipient ? [service] : [service, service],
            content, sender.Store);
        AssertParseError(SignalProtocolError.InvalidSealedSenderMessage, bytes);
    }

    /// <summary>Distinguishes malformed inputs, unknown versions and invalid v2 recipient encodings.</summary>
    [TestMethod]
    public async Task InvalidEnvelopes()
    {
        var peer = new ProtocolTestPeer();
        await AssertErrorAsync(SignalProtocolError.InvalidSealedSenderMessage,
            () => SealedSender.DecryptToUsmcAsync(Array.Empty<byte>(), peer.Store));
        await AssertErrorAsync(SignalProtocolError.UnknownSealedSenderVersion,
            () => SealedSender.DecryptToUsmcAsync(new byte[] { 0x31 }, peer.Store));
        await AssertErrorAsync(SignalProtocolError.InvalidProtobufEncoding,
            () => SealedSender.DecryptToUsmcAsync(new byte[] { 0x11 }, peer.Store));
        await AssertErrorAsync(SignalProtocolError.InvalidProtobufEncoding,
            () => SealedSender.DecryptToUsmcAsync(new byte[] { 0x22 }, peer.Store));
        AssertParseError(SignalProtocolError.InvalidSealedSenderMessage, []);
        AssertParseError(SignalProtocolError.UnknownSealedSenderVersion, [0x24]);
        AssertParseError(SignalProtocolError.InvalidProtobufEncoding, [0x23, 0x80]);
        AssertParseError(SignalProtocolError.InvalidProtobufEncoding, [0x23, 0x80, 0x80, 0x80, 0x80, 0x10]);
        AssertParseError(SignalProtocolError.InvalidProtobufEncoding, [0x22, 0]);
        AssertParseError(SignalProtocolError.InvalidProtobufEncoding, [0x23, 1, 2, .. new byte[49]]);
        AssertParseError(SignalProtocolError.InvalidProtobufEncoding, [0x22, 1, .. new byte[16], 1, 0x80, 0, 0]);
        Assert.IsEmpty(SealedSenderV2SentMessage.Parse([0x22, 0, .. new byte[32]]).Recipients);
    }

    /// <summary>Rejects mutated v1 and v2 protected fields and sender certificates for another identity.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task EnvelopeAuthentication(bool v2)
    {
        var sender = new ProtocolTestPeer();
        var recipient = new ProtocolTestPeer();
        await sender.InitiateAsync(recipient);
        var (_, certificate) = Issue(sender);
        var (_, wrongIdentity) = Issue(new ProtocolTestPeer(sender.Address));
        var content = UnidentifiedSenderMessageContent.Create(CiphertextMessageType.SenderKey, certificate, Message);
        var mismatched = UnidentifiedSenderMessageContent.Create(CiphertextMessageType.SenderKey, wrongIdentity, Message);
        var session = await sender.RecordAsync(recipient);
        byte[] ciphertext = await SealAsync(content);
        byte[] wrong = await SealAsync(mismatched);
        await AssertErrorAsync(SignalProtocolError.InvalidSealedSenderMessage,
            () => SealedSender.DecryptToUsmcAsync(wrong, recipient.Store));
        if (v2)
        {
            foreach (int i in new[] { 1, 33, ciphertext.Length - 1 })
            {
                byte[] mutated = (byte[])ciphertext.Clone();
                mutated[i] ^= 1;
                await AssertErrorAsync(SignalProtocolError.InvalidSealedSenderMessage,
                    () => SealedSender.DecryptToUsmcAsync(mutated, recipient.Store));
            }
        }
        else
        {
            var envelope = Envelope.Parser.ParseFrom(ciphertext.AsSpan(1));
            byte[] staticBytes = envelope.EncryptedStatic.ToByteArray();
            staticBytes[^1] ^= 1;
            var mutatedStatic = envelope.Clone();
            mutatedStatic.EncryptedStatic = ByteString.CopyFrom(staticBytes);
            byte[] changed = [0x11, .. mutatedStatic.ToByteArray()];
            await AssertErrorAsync(SignalProtocolError.InvalidSealedSenderMessage,
                () => SealedSender.DecryptToUsmcAsync(changed, recipient.Store));
            ciphertext[^1] ^= 1;
            await AssertErrorAsync(SignalProtocolError.InvalidSealedSenderMessage,
                () => SealedSender.DecryptToUsmcAsync(ciphertext, recipient.Store));
        }

        async Task<byte[]> SealAsync(UnidentifiedSenderMessageContent value)
        {
            if (!v2)
                return await SealedSender.EncryptFromUsmcAsync(recipient.Address, value, sender.Store);
            var parsed = SealedSenderV2SentMessage.Parse(await SealedSender.EncryptMultiRecipientAsync(
                [recipient.Address], [session], [], value, sender.Store));
            return parsed.GetReceivedMessage(parsed.Recipients.Values.Single());
        }
    }

    private static void AssertParseError(SignalProtocolError expected, byte[] bytes) =>
        Assert.AreEqual(expected, Assert.ThrowsExactly<SignalProtocolException>(() => SealedSenderV2SentMessage.Parse(bytes)).Error);

    private static (PublicKey Root, SenderCertificate Certificate) Issue(ProtocolTestPeer sender)
    {
        var root = KeyPair.Generate();
        var server = KeyPair.Generate();
        var serverCert = ServerCertificate.Create(1, server.PublicKey, root.PrivateKey);
        return (root.PublicKey, SenderCertificate.Create(sender.Address.Name, SenderE164, sender.Identity.PublicKey,
            sender.Address.DeviceId, Expiration, serverCert, server.PrivateKey));
    }
}
