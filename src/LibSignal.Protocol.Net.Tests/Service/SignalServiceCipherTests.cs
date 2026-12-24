// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/SignalServiceCipher.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the service envelope format with local protocol stores and certificate fixtures.</summary>
[TestClass]
public sealed class SignalServiceCipherTests
{
    /// <summary>Transfers a prekey message and then a regular session response.</summary>
    [TestMethod]
    public async Task IdentifiedSession()
    {
        var (sender, receiver) = await CreatePeers();
        int resets = 0;
        var outbound = new SignalServiceCipher(Id(sender), sender.Address.DeviceId, sender.Store);
        var inbound = new SignalServiceCipher(Id(receiver), receiver.Address.DeviceId, receiver.Store,
            resetSenderKeySharedWith: address =>
            {
                Assert.AreEqual(sender.Address, address);
                resets++;
                return Task.CompletedTask;
            });
        var content = new Content { DataMessage = new() { Timestamp = 42, Body = "ping\0" } };
        var encrypted = await outbound.EncryptAsync(receiver.Address, EnvelopeContent.Encrypted(content), ProtocolTestPeer.Now);
        Assert.AreEqual(ChatEnvelopeType.PreKey, encrypted.Type);
        var received = await inbound.DecryptAsync(EnvelopeFor(encrypted, Id(sender), sender.Address.DeviceId));
        Assert.IsNotNull(received);
        Assert.AreEqual(content, received.Content);
        Assert.AreEqual(Id(sender), received.Metadata.SourceServiceId);
        Assert.IsFalse(received.Metadata.SealedSender);
        Assert.AreEqual(received.Metadata, EnvelopeMetadata.FromProto(received.Metadata.ToProto()));
        Assert.AreEqual(1, resets);

        var reply = await inbound.EncryptAsync(sender.Address, EnvelopeContent.Encrypted(new Content
        {
            ReceiptMessage = new() { Type = ReceiptMessage.Types.Type.Delivery }
        }), ProtocolTestPeer.Now);
        Assert.AreEqual(ChatEnvelopeType.DoubleRatchet, reply.Type);
        Assert.IsNotNull((await outbound.DecryptAsync(EnvelopeFor(reply, Id(receiver), receiver.Address.DeviceId)))?.Content.ReceiptMessage);
    }

    /// <summary>Authenticates sealed metadata before invoking the session stores.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task SealedSession(bool identifiedDelivery)
    {
        var (sender, receiver) = await CreatePeers();
        var (certificate, root) = MakeCertificate(sender);
        var outbound = new SignalServiceCipher(Id(sender), sender.Address.DeviceId, sender.Store);
        var inbound = new SignalServiceCipher(Id(receiver), receiver.Address.DeviceId, receiver.Store, [root]);
        var untrusted = new SignalServiceCipher(Id(receiver), receiver.Address.DeviceId, receiver.Store, [KeyPair.Generate().PublicKey]);
        var content = new Content { DataMessage = new() { Timestamp = 42, Body = "sealed" } };
        ByteString group = ByteString.CopyFromUtf8("group");
        var encrypted = await outbound.EncryptAsync(receiver.Address, EnvelopeContent.Encrypted(content, ContentHint.Resendable, group),
            ProtocolTestPeer.Now, certificate);
        Assert.AreEqual(ChatEnvelopeType.UnidentifiedSender, encrypted.Type);
        var envelope = EnvelopeFor(encrypted, identifiedDelivery ? Id(sender) : null, sender.Address.DeviceId);
        await Assert.ThrowsExactlyAsync<SignalProtocolException>(() => untrusted.DecryptAsync(envelope));
        Assert.IsNull(await receiver.Store.LoadSessionAsync(sender.Address));

        var received = await inbound.DecryptAsync(envelope);
        Assert.IsNotNull(received);
        Assert.AreEqual(content, received.Content);
        Assert.AreEqual("+14155550100", received.Metadata.SourceE164);
        Assert.AreEqual(group, received.Metadata.GroupId);
        Assert.AreEqual(!identifiedDelivery, received.Metadata.SealedSender);
    }

    /// <summary>Wraps a sender-key ciphertext for group delivery and decrypts it on a recipient device.</summary>
    [TestMethod]
    public async Task SealedGroup()
    {
        var (sender, receiver) = await CreatePeers();
        var (certificate, root) = MakeCertificate(sender);
        var outbound = new SignalServiceCipher(Id(sender), sender.Address.DeviceId, sender.Store);
        var inbound = new SignalServiceCipher(Id(receiver), receiver.Address.DeviceId, receiver.Store, [root]);
        Guid distribution = Guid.Parse("468e83e9-f47f-449a-8da5-ca7bfa9f93ce");
        var distributionMessage = await GroupCipher.CreateDistributionAsync(sender.Address, distribution, sender.Store);
        await GroupCipher.ProcessDistributionAsync(sender.Address, distributionMessage, receiver.Store);

        var content = new Content { DataMessage = new() { Timestamp = 42, Body = "group" } };
        var sent = SealedSenderV2SentMessage.Parse(await outbound.EncryptForGroupAsync(distribution, [receiver.Address],
            [await sender.RecordAsync(receiver)], certificate, content));
        var encrypted = sent.GetReceivedMessage(sent.Recipients[Id(receiver)]);
        var received = await inbound.DecryptAsync(new Envelope
        {
            Type = Envelope.Types.Type.UnidentifiedSender,
            Content = ByteString.CopyFrom(encrypted),
            ServerTimestamp = Stamp.EpochMilliseconds
        });
        Assert.IsNotNull(received);
        Assert.AreEqual(content, received.Content);
        Assert.AreEqual(CiphertextMessageType.SenderKey, received.Metadata.CiphertextMessageType);
    }

    /// <summary>Decodes a plaintext decryption error without mutating any session state.</summary>
    [TestMethod]
    public async Task PlaintextDecryptionError()
    {
        var (sender, receiver) = await CreatePeers();
        var outbound = new SignalServiceCipher(Id(sender), sender.Address.DeviceId, sender.Store);
        var inbound = new SignalServiceCipher(Id(receiver), receiver.Address.DeviceId, receiver.Store);
        var decryptionError = LibSignal.Protocol.DecryptionErrorMessage.ForOriginal([], CiphertextMessageType.SenderKey, Stamp, 1);
        var content = EnvelopeContent.Plaintext(PlaintextContent.FromDecryptionError(decryptionError));
        var encrypted = await outbound.EncryptAsync(receiver.Address, content, ProtocolTestPeer.Now);
        var received = await inbound.DecryptAsync(EnvelopeFor(encrypted, Id(sender), sender.Address.DeviceId));
        Assert.IsNotNull(received);
        Assert.AreEqual(ByteString.CopyFrom(decryptionError.Serialize()), received.Content.DecryptionErrorMessage);
        Assert.IsNull(await receiver.Store.LoadSessionAsync(sender.Address));
    }

    private static Timestamp Stamp => Timestamp.FromDateTimeOffset(ProtocolTestPeer.Now);

    private static ServiceId Id(ProtocolTestPeer peer) => ServiceId.Parse(peer.Address.Name)!.Value;

    private static async Task<(ProtocolTestPeer Sender, ProtocolTestPeer Receiver)> CreatePeers()
    {
        var sender = new ProtocolTestPeer(new ProtocolAddress("ab13149d-b826-40af-afbc-ab6e13c8a9cb", new DeviceId(1)));
        var receiver = new ProtocolTestPeer(new ProtocolAddress("a595bf5e-241e-435b-b5a4-e0ff975dd55b", new DeviceId(2)));
        await sender.InitiateAsync(receiver);
        return (sender, receiver);
    }

    private static (SenderCertificate Certificate, PublicKey Root) MakeCertificate(ProtocolTestPeer sender)
    {
        var root = KeyPair.Generate();
        var signer = KeyPair.Generate();
        var certificate = ServerCertificate.Create(1, signer.PublicKey, root.PrivateKey);
        return (SenderCertificate.Create(sender.Address.Name, "+14155550100", sender.Identity.PublicKey, sender.Address.DeviceId,
            Stamp.AddMilliseconds(10_000), certificate, signer.PrivateKey), root.PublicKey);
    }

    private static Envelope EnvelopeFor(ChatDeviceMessage message, ServiceId? source, DeviceId sourceDevice)
    {
        var envelope = new Envelope
        {
            Type = (Envelope.Types.Type)message.Type,
            Content = ByteString.CopyFrom(message.Content.Span),
            ServerTimestamp = Stamp.EpochMilliseconds
        };
        if (source is { } sourceId)
        {
            envelope.SourceServiceIdBinary = ByteString.CopyFrom(sourceId.ToBinary());
            envelope.SourceDeviceId = sourceDevice.Value;
        }
        return envelope;
    }
}
