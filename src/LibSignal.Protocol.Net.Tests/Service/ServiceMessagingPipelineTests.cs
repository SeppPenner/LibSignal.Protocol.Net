// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the Signal-Android v8.40.2 SignalServiceMessageSender.java and SignalServiceMessageReceiver.java ports.

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Crypto;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Keys;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Proto;
using LibSignal.Service.Proto.Groups.Local;
using LibSignal.Service.Registration;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exchanges service messages between in-process clients without contacting a Signal server.</summary>
[TestClass]
public sealed partial class ServiceMessagingPipelineTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeMilliseconds(1_750_000_000_000);
    private const ulong Timestamp = 1_750_000_000_000;

    /// <summary>Exchanges a direct message and a receipt using identified or sealed sender.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ExchangesDirectMessages(bool sealedSender)
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var access = sealedSender ? SealedSenderAccess.Unrestricted(alice.Certificate) : null;
        var first = await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = Timestamp, Body = "hello" }, new(Access: access));
        Assert.IsInstanceOfType<SendMessageResult.Success>(first);
        var received = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Single());
        Assert.AreEqual("hello", received.Content.DataMessage.Body);
        Assert.AreEqual(CiphertextMessageType.PreKey, received.Metadata.EnvelopeMetadata.CiphertextMessageType);
        Assert.AreEqual(alice.Id, received.Metadata.EnvelopeMetadata.SourceServiceId);
        Assert.AreEqual(sealedSender, received.Metadata.EnvelopeMetadata.SealedSender);
        Assert.AreEqual(received.Content, Content.Parser.ParseFrom(received.Message.Content));

        await bob.Sender.SendReceiptAsync(alice.Id, new(ReceiptMessage.Types.Type.Delivery, [Timestamp], Timestamp + 1));
        var reply = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(alice.Inbox.Single());
        Assert.AreEqual(Timestamp, reply.Content.ReceiptMessage.Timestamp.Single());
        Assert.AreEqual(CiphertextMessageType.Whisper, reply.Metadata.EnvelopeMetadata.CiphertextMessageType);
    }

    /// <summary>Discovers a linked device and sends it the same message in a padded transcript.</summary>
    [TestMethod]
    public async Task SendsLinkedDeviceTranscript()
    {
        var network = new Network();
        var alice = network.Add();
        alice.Store.IsMultiDevice = true;
        var linked = network.Add(alice.Identity, device: 2);
        var bob = network.Add();
        var stages = new List<ServiceSendStage>();
        var attachment = new SignalServiceAttachmentPointer
        {
            CdnNumber = 3, Key = ByteString.CopyFrom(new byte[64]), RemoteId = new SignalServiceAttachmentRemoteId.V4("view-once")
        };
        var result = await alice.Sender.SendDataAsync(bob.Id, new()
        {
            Timestamp = Timestamp,
            Body = "transcript",
            IsViewOnce = true,
            ExpiresInSeconds = 30,
            Attachments = [attachment]
        }, new(Access: SealedSenderAccess.Unrestricted(alice.Certificate)) { Progress = stages.Add });
        CollectionAssert.AreEqual(new[] { ServiceSendStage.MessageEncrypted, ServiceSendStage.MessageSent,
            ServiceSendStage.SyncMessageEncrypted, ServiceSendStage.SyncMessageSent }, stages);
        Assert.IsTrue(Assert.IsInstanceOfType<SendMessageResult.Success>(result).NeedsSync);
        var received = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(linked.Inbox.Single());
        Assert.AreEqual("transcript", received.Content.SyncMessage.Sent.Message.Body);
        Assert.IsTrue(Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Single()).Content.DataMessage
            .Attachments.Single().HasCdnKey);
        Assert.IsEmpty(received.Content.SyncMessage.Sent.Message.Attachments);
        Assert.AreEqual(Timestamp, received.Content.SyncMessage.Sent.ExpirationStartTimestamp);
        var status = received.Content.SyncMessage.Sent.UnidentifiedStatus.Single();
        Assert.AreEqual(ByteString.CopyFrom(bob.Id.ToBinary()), status.DestinationServiceIdBinary);
        Assert.IsTrue(status.HasUnidentified);
        Assert.IsFalse(status.Unidentified);
        Assert.AreEqual(bob.Id, ServiceId.ParseBinary(received.Content.SyncMessage.Sent.DestinationServiceIdBinary.Span));
        Assert.IsTrue(received.Content.SyncMessage.HasPadding);
        Assert.IsEmpty(alice.Inbox);
    }

    /// <summary>Uses the upstream urgency for the payload while allowing the caller to override it.</summary>
    [TestMethod]
    [DataRow(SyncMessage.Types.Request.Types.Type.Contacts, true)]
    [DataRow(SyncMessage.Types.Request.Types.Type.Keys, true)]
    [DataRow(SyncMessage.Types.Request.Types.Type.Blocked, false)]
    [DataRow(SyncMessage.Types.Request.Types.Type.Configuration, false)]
    public async Task SyncDeliveryUrgency(SyncMessage.Types.Request.Types.Type type, bool urgent)
    {
        var network = new Network();
        var primary = network.Add();
        primary.Store.IsMultiDevice = true;
        var linked = network.Add(primary.Identity, device: 2);
        var request = new RequestMessage(type);
        Assert.AreEqual(urgent, request.IsUrgent);
        var sync = SignalServiceSyncMessage.ForRequest(request);
        Assert.IsInstanceOfType<SendMessageResult.Success>(await primary.Sender.SendSyncAsync(sync, Timestamp));
        Assert.AreEqual(urgent, network.LastUrgency);
        Assert.AreEqual(type, Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(linked.Inbox.Single()).Content.SyncMessage.Request.Type);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await primary.Sender.SendSyncAsync(sync, Timestamp + 1, urgent: !urgent));
        Assert.AreEqual(!urgent, network.LastUrgency);
    }

    /// <summary>Marks read and attachment backfill requests urgent and keeps ordinary syncs at normal priority.</summary>
    [TestMethod]
    public void SyncPayloadUrgency()
    {
        var reference = new SyncedMessageReference(new Aci(Guid.Parse("60b6f576-c960-4ae3-9051-45f1f83e0d1b")), Timestamp);
        Assert.IsTrue(SignalServiceSyncMessage.ForRead([reference]).IsUrgent);
        Assert.IsTrue(SignalServiceSyncMessage.FromProto(new SyncMessage { AttachmentBackfillRequest = new() }).IsUrgent);
        Assert.IsFalse(SignalServiceSyncMessage.ForViewed([reference]).IsUrgent);
        Assert.IsFalse(SignalServiceSyncMessage.ForViewOnceOpen(reference).IsUrgent);
        Assert.IsFalse(SignalServiceSyncMessage.ForConfiguration(new(false, false, false, false)).IsUrgent);
        Assert.IsFalse(SignalServiceSyncMessage.FromProto(new SyncMessage { AttachmentBackfillResponse = new() }).IsUrgent);
    }

    /// <summary>Round-trips the two call offer codes and five hangup codes and rejects other values.</summary>
    [TestMethod]
    public void LegacyCallTypeCodes()
    {
        string[] offers = ["audio_call", "video_call"];
        string[] hangups = ["normal", "accepted", "declined", "busy", "need_permission"];
        for (int index = 0; index < offers.Length; index++)
        {
            var type = (CallMessage.Types.Offer.Types.Type)index;
            Assert.AreEqual(type, OfferMessage.ParseTypeCode(offers[index]));
            Assert.AreEqual(offers[index], OfferMessage.GetTypeCode(type));
        }
        for (int index = 0; index < hangups.Length; index++)
        {
            var type = (CallMessage.Types.Hangup.Types.Type)index;
            Assert.AreEqual(type, HangupMessage.ParseTypeCode(hangups[index]));
            Assert.AreEqual(hangups[index], HangupMessage.GetTypeCode(type));
        }
        Assert.ThrowsExactly<ArgumentException>(() => OfferMessage.ParseTypeCode("AUDIO_CALL"));
        Assert.ThrowsExactly<ArgumentException>(() => HangupMessage.ParseTypeCode("NORMAL"));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => OfferMessage.GetTypeCode((CallMessage.Types.Offer.Types.Type)2));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => HangupMessage.GetTypeCode((CallMessage.Types.Hangup.Types.Type)5));
    }

    /// <summary>Installs a primary-generated PNI sync after authenticated session delivery to a linked device.</summary>
    [TestMethod]
    [DataRow(true, true)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    public async Task ReceivesNumberChangeSync(bool binary, bool hasKem)
    {
        var network = new Network();
        var primary = network.Add();
        var linked = network.Add(primary.Identity, device: 2);
        var phone = new Pni(Guid.NewGuid());
        var prepared = PreparedDeviceIdentity.Generate();
        var init = new SyncMessage.Types.PniChangeNumber
        {
            IdentityKeyPair = ByteString.CopyFrom(prepared.Identity.Serialize()),
            SignedPreKey = ByteString.CopyFrom(prepared.SignedPreKey.Serialize()),
            RegistrationId = prepared.RegistrationId,
            NewE164 = "+12025550124"
        };
        if (hasKem)
            init.LastResortKyberPreKey = ByteString.CopyFrom(prepared.LastResortPreKey.Serialize());
        var encrypted = await primary.Sender.EncryptPniInitializationAsync(linked.Device, init);
        var envelope = new Envelope
        {
            Type = (Envelope.Types.Type)encrypted.Type, ClientTimestamp = Timestamp, ServerTimestamp = Timestamp + 1,
            SourceServiceIdBinary = ByteString.CopyFrom(primary.Id.ToBinary()), SourceDeviceId = primary.Device.Value,
            DestinationServiceIdBinary = ByteString.CopyFrom(linked.Id.ToBinary()), Content = ByteString.CopyFrom(encrypted.Content.Span)
        };
        if (binary)
            envelope.UpdatedPniBinary = ByteString.CopyFrom(phone.Uuid.ToByteArray(bigEndian: true));
        else
            envelope.UpdatedPni = phone.ToString();

        var received = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(
            await linked.Receiver.ReceiveAsync(envelope, Timestamp + 2));
        var aci = linked.Identity.Aci;
        var change = LinkedNumberChange.Read(received, aci, linked.Device);
        Assert.IsNotNull(change);
        Assert.AreEqual(phone, change.Pni);
        Assert.AreEqual(prepared.RegistrationId, change.RegistrationId);
        Assert.AreEqual(hasKem, change.LastResortPreKey is not null);
        Assert.IsNull(LinkedNumberChange.Read(received, aci, linked.Device, Timestamp + 1));
        Assert.IsNull(LinkedNumberChange.Read(received, aci, primary.Device));
        Assert.IsNull(LinkedNumberChange.Read(received, new Aci(Guid.NewGuid()), linked.Device));
        envelope.UpdatedPni = phone.ToString();
        envelope.UpdatedPniBinary = ByteString.CopyFrom([1]);
        var invalid = received.Message.Clone();
        invalid.Envelope = envelope.ToByteString();
        Assert.ThrowsExactly<System.IO.InvalidDataException>(() => LinkedNumberChange.Read(received with { Message = invalid },
            aci, linked.Device));
        var stores = await change.CreateInMemoryStoresAsync(new InMemorySignalServiceDataStore(aci, linked.Store));
        Assert.AreEqual(prepared.Identity.IdentityKey, (await stores.PniStore!.GetIdentityKeyPairAsync()).IdentityKey);
    }

    /// <summary>Tries an alternative anonymous authorization before using the identified route.</summary>
    [TestMethod]
    [DataRow(1, true)]
    [DataRow(2, false)]
    public async Task FallsBackAfterAnonymousAuthorizationRejection(int rejected, bool unidentified)
    {
        var network = new Network { RejectAnonymousSends = rejected };
        var alice = network.Add();
        var bob = network.Add();
        var first = SealedSenderAccess.ForRecipient(alice.Certificate, new UnidentifiedAccess(new byte[16]));
        var fallback = SealedSenderAccess.Unrestricted(alice.Certificate);
        var sent = Assert.IsInstanceOfType<SendMessageResult.Success>(
            await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = Timestamp, Body = "fallback" },
                new(Access: first, FallbackAccess: fallback)));
        Assert.AreEqual(rejected, network.RejectedAnonymousSends);
        Assert.AreEqual(unidentified, sent.Unidentified);
        var message = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Single());
        Assert.AreEqual(unidentified, message.Metadata.EnvelopeMetadata.SealedSender);
        Assert.AreEqual("fallback", message.Content.DataMessage.Body);
    }

    /// <summary>Preserves the reply setting in a sent story's linked-device transcript.</summary>
    [TestMethod]
    public async Task SyncsStoryDistributionManifest()
    {
        var network = new Network();
        var alice = network.Add();
        alice.Store.IsMultiDevice = true;
        var linked = network.Add(alice.Identity, device: 2);
        var bob = network.Add();
        var manifest = new[] { new LibSignal.Service.Messages.Multidevice.SignalServiceStoryMessageRecipient(bob.Id, ["distribution"], false) };
        var results = await alice.Sender.SendGroupStoryAsync(Guid.NewGuid(), [bob.Id], Timestamp,
            new SignalServiceStoryMessage { TextAttachment = new SignalServiceTextAttachment { Text = "story" } },
            alice.Certificate, manifest);
        Assert.HasCount(1, results);
        var send = network.GroupSends.Single();
        Assert.AreEqual((Timestamp, false, false), (send.Timestamp, send.Online, send.Urgent));
        var story = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Last());
        Assert.AreEqual("story", story.Content.StoryMessage.TextAttachment.Text);
        var transcript = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(linked.Inbox.Single()).Content.SyncMessage.Sent;
        Assert.AreEqual("story", transcript.StoryMessage.TextAttachment.Text);
        var recipient = transcript.StoryMessageRecipients.Single();
        Assert.AreEqual(bob.Id, ServiceIdentifiers.Parse(null, recipient.DestinationServiceIdBinary.Span));
        Assert.IsTrue(recipient.HasIsAllowedToReply);
        Assert.IsFalse(recipient.IsAllowedToReply);
        Assert.AreEqual("distribution", recipient.DistributionListIds.Single());
    }

    /// <summary>Routes a message addressed to the PNI through its protocol identity store.</summary>
    [TestMethod]
    public async Task ReceivesThroughPniStore()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var pni = new Pni(Guid.NewGuid());
        var pniKeys = IdentityKeyPair.Generate();
        var pniStore = new InMemorySignalServiceAccountDataStore(pniKeys, 124);
        var bobStores = new InMemorySignalServiceDataStore(bob.Identity.Aci, bob.Store, pni, pniStore);
        var keyPair = KeyPair.Generate();
        var signed = new SignedPreKeyRecord(1, new Timestamp(Timestamp), keyPair,
            pniKeys.PrivateKey.CalculateSignature(keyPair.PublicKey.Serialize()));
        var pq = KyberPreKeyRecord.Generate(KemKeyType.Kyber1024, 2, pniKeys.PrivateKey);
        await pniStore.SaveSignedPreKeyAsync(signed.Id, signed);
        await pniStore.SaveLastResortKyberPreKeyAsync(pq.Id, pq);
        var bundle = new PreKeyBundle(124, bob.Device, null, signed.Id, signed.PublicKey, signed.Signature.Span,
            pq.Id, pq.PublicKey, pq.Signature.Span, pniKeys.IdentityKey);
        var remote = pni.ToServiceId().ToProtocolAddress(bob.Device);
        var source = alice.Id.ToProtocolAddress(alice.Device);
        await new SignalSessionBuilder(source, remote, alice.Store).ProcessAsync(bundle, Now);
        var encrypted = await new SignalServiceCipher(alice.Id, alice.Device, alice.Store).EncryptAsync(remote,
            EnvelopeContent.Encrypted(new Content { DataMessage = new() { Timestamp = Timestamp, Body = "pni" } }), Now);
        var envelope = new Envelope
        {
            Type = Envelope.Types.Type.PrekeyMessage, ClientTimestamp = Timestamp, ServerTimestamp = Timestamp + 1,
            SourceServiceIdBinary = ByteString.CopyFrom(alice.Id.ToBinary()), SourceDeviceId = alice.Device.Value,
            DestinationServiceIdBinary = ByteString.CopyFrom(pni.ToBinary()), Content = ByteString.CopyFrom(encrypted.Content.Span)
        };
        var result = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(
            await new SignalServiceMessageReceiver(bobStores, bob.Device, []).ReceiveAsync(envelope, Timestamp + 2));
        Assert.AreEqual(pni.ToServiceId(), result.Metadata.EnvelopeMetadata.DestinationServiceId);
        Assert.AreEqual("pni", result.Content.DataMessage.Body);
        Assert.IsNull(await bob.Store.LoadSessionAsync(source));
        Assert.IsNotNull(await pniStore.LoadSessionAsync(source));
    }

    /// <summary>Repairs both missing devices and changed registrations before resending.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RetriesDeviceChanges(bool stale)
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var established = new List<ServiceId>();
        alice.Sender.SessionsEstablished += established.Add;
        await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = Timestamp, Body = "first" });
        var target = stale ? network.Add(bob.Identity, registration: 124) : network.Add(bob.Identity, device: 2);
        var result = Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = Timestamp + 1, Body = "second" }));
        Assert.AreEqual(stale ? 1 : 2, result.Devices.Count);
        Assert.AreEqual(1, network.DeviceErrors);
        CollectionAssert.AreEqual(new[] { bob.Id, bob.Id }, established);
        var received = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(target.Inbox.Single());
        Assert.AreEqual("second", received.Content.DataMessage.Body);
        Assert.AreEqual(CiphertextMessageType.PreKey, received.Metadata.EnvelopeMetadata.CiphertextMessageType);
    }

    /// <summary>Distributes a sender key and exchanges multiple sealed messages with two other accounts.</summary>
    [TestMethod]
    public async Task ExchangesSenderKeyMessages()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var carol = network.Add();
        var distribution = Guid.NewGuid();
        var access = network.Endorse(alice, bob, carol);
        for (ulong i = 0; i < 2; i++)
        {
            ulong timestamp = Timestamp + i;
            var results = await alice.Sender.SendGroupAsync(distribution, [bob.Id, carol.Id], timestamp,
                new Content { DataMessage = new() { Timestamp = timestamp, Body = "group" } }, access.ForGroup, access.ForIndividual);
            Assert.HasCount(2, results);
            Assert.IsTrue(results.All(result => result is SendMessageResult.Success { Unidentified: true }));
        }
        foreach (var target in new[] { bob, carol })
        {
            Assert.HasCount(3, target.Inbox);
            var key = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(target.Inbox[0]);
            Assert.IsTrue(key.Content.HasSenderKeyDistributionMessage);
            foreach (var result in target.Inbox.Skip(1))
            {
                var delivered = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(result);
                Assert.AreEqual("group", delivered.Content.DataMessage.Body);
                Assert.AreEqual(CiphertextMessageType.SenderKey, delivered.Metadata.EnvelopeMetadata.CiphertextMessageType);
            }
        }
    }

    /// <summary>Keeps the distribution queueable even when the group payload is online-only.</summary>
    [TestMethod]
    public async Task SenderKeyDistributionUsesCurrentTimeAndQueues()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var authorization = network.Endorse(alice, bob);
        const ulong payloadTimestamp = Timestamp - 1000;
        var body = new Content { DataMessage = new() { Timestamp = payloadTimestamp, Body = "group" } };
        await alice.Sender.SendGroupAsync(Guid.NewGuid(), [bob.Id], payloadTimestamp, body,
            authorization.ForGroup, authorization.ForIndividual, new(Online: true, Urgent: false));

        Assert.AreEqual((Timestamp, false), network.IndividualSends.Single());
        var send = network.GroupSends.Single();
        Assert.AreEqual((payloadTimestamp, true, false), (send.Timestamp, send.Online, send.Urgent));
        Assert.IsTrue(Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox[0]).Content.HasSenderKeyDistributionMessage);
        Assert.AreEqual("group", Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox[1]).Content.DataMessage.Body);
    }

    /// <summary>Restores the primary even when a shared linked-device session remains active.</summary>
    [TestMethod]
    public async Task RestoresArchivedPrimarySessionBeforeGroupFanOut()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var linked = network.Add(bob.Identity, device: 2);
        var distribution = Guid.NewGuid();
        var authorization = network.Endorse(alice, bob);
        var body = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "group" } };
        await alice.Sender.SendGroupAsync(distribution, [bob.Id], Timestamp, body, authorization.ForGroup, authorization.ForIndividual);
        await alice.Store.ArchiveSessionAsync(bob.Id.ToProtocolAddress(bob.Device));
        network.GroupSends.Clear();
        body.DataMessage.Timestamp++;
        await alice.Sender.SendGroupAsync(distribution, [bob.Id], Timestamp + 1, body, authorization.ForGroup, authorization.ForIndividual);

        Assert.AreEqual(0, network.DeviceErrors);
        CollectionAssert.AreEquivalent(new[] { bob.Device, linked.Device }, network.GroupSends.Single().Devices);
        Assert.AreEqual("group", Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(linked.Inbox.Last()).Content.DataMessage.Body);
    }

    /// <summary>Establishes missing sessions for the fan-out before transmitting individual messages.</summary>
    [TestMethod]
    public async Task PrefetchesFanOutSessionsBeforeSending()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var carol = network.Add();
        var established = new List<ServiceId>();
        alice.Sender.SessionsEstablished += recipient =>
        {
            Assert.IsEmpty(bob.Inbox);
            Assert.IsEmpty(carol.Inbox);
            established.Add(recipient);
        };
        var content = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "fan-out" } };
        var results = await alice.Sender.SendIndividualFanOutAsync([bob.Id, carol.Id], Timestamp, content);
        CollectionAssert.AreEqual(new[] { bob.Id, carol.Id }, established);
        Assert.IsTrue(results.All(result => result is SendMessageResult.Success));
        Assert.AreEqual("fan-out", Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Single()).Content.DataMessage.Body);
        Assert.AreEqual("fan-out", Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(carol.Inbox.Single()).Content.DataMessage.Body);
    }

    /// <summary>Distributes an existing sender key to a new device before retrying a group send.</summary>
    [TestMethod]
    public async Task RetriesGroupDeviceMismatch()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var distribution = Guid.NewGuid();
        var authorization = network.Endorse(alice, bob);
        var body = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "group" } };
        await alice.Sender.SendGroupAsync(distribution, [bob.Id], Timestamp, body, authorization.ForGroup, authorization.ForIndividual);
        var linked = network.Add(bob.Identity, device: 2);
        body.DataMessage.Timestamp++;
        var stages = new List<ServiceSendStage>();
        await alice.Sender.SendGroupAsync(distribution, [bob.Id], Timestamp + 1, body, authorization.ForGroup,
            authorization.ForIndividual, new() { Progress = stages.Add });
        CollectionAssert.AreEqual(new[] { ServiceSendStage.SenderKeyShared, ServiceSendStage.MessageEncrypted, ServiceSendStage.MessageSent }, stages);
        Assert.AreEqual(1, network.DeviceErrors);
        Assert.HasCount(2, linked.Inbox);
        Assert.IsTrue(Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(linked.Inbox[0]).Content.HasSenderKeyDistributionMessage);
        Assert.AreEqual("group", Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(linked.Inbox[1]).Content.DataMessage.Body);
    }

    /// <summary>Generates a retry receipt for a lost session and recovers after the sender archives it.</summary>
    [TestMethod]
    public async Task RetriesAfterDecryptionFailure()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = Timestamp, Body = "init" });
        await bob.Sender.SendDataAsync(alice.Id, new() { Timestamp = Timestamp + 1, Body = "ack" });
        bob = network.Add(bob.Identity);
        await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = Timestamp + 2, Body = "lost" });
        var failure = Assert.IsInstanceOfType<ReceivedServiceMessage.Undecryptable>(bob.Inbox.Single());
        Assert.AreEqual(SignalProtocolError.SessionNotFound, failure.Error.Error);
        Assert.IsNotNull(failure.RetryReceipt);
        await bob.Sender.SendRetryReceiptAsync(alice.Id, Timestamp + 3, failure.RetryReceipt);
        var report = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(alice.Inbox.Last());
        Assert.IsNotNull(report.DecryptionError);
        await alice.Sender.ResendForRetryAsync(bob.Id, bob.Device, report.DecryptionError, Timestamp + 2,
            new Content { DataMessage = new() { Timestamp = Timestamp + 2, Body = "lost" } });
        var recovered = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Last());
        Assert.AreEqual("lost", recovered.Content.DataMessage.Body);
    }

    /// <summary>Returns the original proof or rate-limit status so the app can decide when to retry.</summary>
    [TestMethod]
    [DataRow(428, SendMessageResult.FailureKind.ProofRequired)]
    [DataRow(429, SendMessageResult.FailureKind.RateLimited)]
    public async Task KeepsRateLimitAndProofResponses(int status, SendMessageResult.FailureKind reason)
    {
        var network = new Network { RejectedStatus = status };
        var alice = network.Add();
        var bob = network.Add();
        var result = Assert.IsInstanceOfType<SendMessageResult.Failure>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = Timestamp, Body = "hello" }));
        Assert.AreEqual(reason, result.Reason);
        var error = Assert.IsInstanceOfType<MessageStatusException>(result.Error);
        Assert.AreEqual(status, error.StatusCode);
        if (status == 428)
            Assert.AreEqual("challenge", error.ProofRequired?.Token);
        Assert.IsEmpty(bob.Inbox);
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed record ClientIdentity(Aci Aci, IdentityKeyPair Key)
    {
        internal static ClientIdentity Create() => new(new Aci(Guid.NewGuid()), IdentityKeyPair.Generate());
    }

    private sealed class Client(ClientIdentity identity, DeviceId device, uint registration, Network network)
    {
        internal ClientIdentity Identity { get; } = identity;
        internal DeviceId Device { get; } = device;
        internal uint Registration { get; } = registration;
        internal ServiceId Id => Identity.Aci.ToServiceId();
        internal InMemorySignalServiceAccountDataStore Store { get; } = new(identity.Key, registration);
        internal List<ReceivedServiceMessage> Inbox { get; } = [];
        internal SignalServiceMessageSender Sender { get; set; } = null!;
        internal SenderCertificate Certificate { get; set; } = null!;
        internal SignalServiceMessageReceiver Receiver { get; set; } = null!;
        internal bool UseOneTimeKeys { get; set; }
        private uint keyId;

        internal void Initialize(PublicKey root, ServerCertificate signer, PrivateKey signerKey)
        {
            var stores = new InMemorySignalServiceDataStore(Identity.Aci, Store);
            Certificate = SenderCertificate.Create(Id.ToString(), null, Identity.Key.PublicKey, Device,
                new Timestamp(Timestamp + 600_000), signer, signerKey);
            Receiver = new SignalServiceMessageReceiver(stores, Device, [root]);
            Sender = new SignalServiceMessageSender(stores, Device, new Transport(network, this), network,
                timeProvider: new FixedClock());
        }

        internal async Task<PreKeyBundle> BundleAsync()
        {
            uint id = ++keyId;
            var key = KeyPair.Generate();
            var signed = new SignedPreKeyRecord(id, new Timestamp(Timestamp), key,
                Identity.Key.PrivateKey.CalculateSignature(key.PublicKey.Serialize()));
            var pq = KyberPreKeyRecord.Generate(KemKeyType.Kyber1024, id, Identity.Key.PrivateKey);
            await Store.SaveSignedPreKeyAsync(id, signed);
            await Store.SaveLastResortKyberPreKeyAsync(id, pq);
            PreKeyRecord? oneTime = UseOneTimeKeys ? new PreKeyRecord(id, KeyPair.Generate()) : null;
            if (oneTime is not null)
                await Store.SavePreKeyAsync(id, oneTime);
            return new PreKeyBundle(Registration, Device, oneTime is null ? null : (id, oneTime.PublicKey), id, key.PublicKey, signed.Signature.Span,
                id, pq.PublicKey, pq.Signature.Span, Identity.Key.IdentityKey);
        }
    }

    private sealed class Network : IServicePreKeySource
    {
        private readonly KeyPair root = KeyPair.Generate();
        private readonly KeyPair signer = KeyPair.Generate();
        internal ServerSecretParams GroupIssuer { get; } = ServerSecretParams.Generate(new byte[32]);
        internal Dictionary<(ServiceId Id, DeviceId Device), Client> Clients { get; } = [];
        internal int DeviceErrors { get; set; }
        internal int? RejectedStatus { get; init; }
        internal Func<ServiceId, Exception?>? RejectSend { get; set; }
        internal Action<ServiceId>? FetchingKeys { get; set; }
        internal Func<Envelope, Task>? BeforeDelivery { get; set; }
        internal Func<ServiceId, Task>? AfterSend { get; set; }
        internal IReadOnlyList<ChatDeviceMismatch>? GroupMismatch { get; set; }
        internal int RejectAnonymousSends { get; init; }
        internal int RejectedAnonymousSends { get; set; }
        internal bool LastUrgency { get; set; }
        internal List<(ulong Timestamp, bool Online)> IndividualSends { get; } = [];
        internal List<(ulong Timestamp, bool Online, bool Urgent, DeviceId[] Devices)> GroupSends { get; } = [];

        internal Client Add(ClientIdentity? identity = null, int device = 1, uint registration = 113)
        {
            var client = new Client(identity ?? ClientIdentity.Create(), new DeviceId(device), registration, this);
            client.Initialize(root.PublicKey, ServerCertificate.Create(1, signer.PublicKey, root.PrivateKey), signer.PrivateKey);
            Clients[(client.Id, client.Device)] = client;
            return client;
        }

        internal Pni AttachPhoneIdentity(Client owner, Client phone)
        {
            var pni = new Pni(phone.Identity.Aci.Uuid);
            Clients[(pni.ToServiceId(), owner.Device)] = phone;
            var stores = new InMemorySignalServiceDataStore(owner.Identity.Aci, owner.Store, pni, phone.Store);
            phone.Receiver = new SignalServiceMessageReceiver(stores, owner.Device, [root.PublicKey]);
            return pni;
        }

        internal SenderCertificate IssueCertificate(Client client, string subject) =>
            SenderCertificate.Create(subject, null, client.Identity.Key.PublicKey, client.Device,
                new Timestamp(Timestamp + 600_000), ServerCertificate.Create(1, signer.PublicKey, root.PrivateKey), signer.PrivateKey);

        internal GroupSendEndorsements Endorse(Client sending, params Client[] targets)
        {
            var group = GroupSecretParams.Generate();
            var ids = targets.Prepend(sending).Select(client => client.Id).ToArray();
            var state = new DecryptedGroup();
            state.Members.Add(ids.Select(id => new DecryptedMember { AciBytes = ByteString.CopyFrom(id.ToBinary()) }));
            ulong expires = GroupSendEndorsementsResponse.DefaultExpiration(Timestamp / 1000);
            var key = GroupSendDerivedKeyPair.ForExpiration(expires, GroupIssuer);
            var response = GroupSendEndorsementsResponse.Issue(ids.Select(group.EncryptServiceId), key, new byte[32]);
            var accepted = new GroupsV2Operations(new ClientZkOperations(GroupIssuer.GetPublicParams()), 12)
                .ForGroup(group).ReceiveEndorsements(sending.Identity.Aci, state, response, Now);
            return new(accepted!, sending.Certificate, group);
        }

        public async Task<IReadOnlyList<PreKeyBundle>> GetPreKeysAsync(ServiceId destination, DeviceId device,
            SealedSendAuthorization? authorization = null, CancellationToken cancellationToken = default)
        {
            FetchingKeys?.Invoke(destination);
            var bundles = new List<PreKeyBundle>();
            foreach (var (_, client) in Clients.Where(entry => entry.Key.Id == destination && (device.Value == 1 || entry.Key.Device == device)))
                bundles.Add(await client.BundleAsync());
            return bundles;
        }

        public Task<PreKeyBundle> GetPreKeyAsync(ServiceId destination, DeviceId device, CancellationToken cancellationToken = default) =>
            Clients[(destination, device)].BundleAsync();
    }

    private sealed class Transport(Network network, Client sender) : IServiceMessageTransport
    {
        public async Task<SendMessageResponse> SendMessageAsync(ServiceId destination, ulong timestamp,
            IReadOnlyList<ChatDeviceMessage> messages, bool story, SealedSendAuthorization? authorization = null,
            IReadOnlyList<ChatDeviceMessage>? authenticatedFallback = null, bool online = false, bool urgent = true,
            CancellationToken cancellationToken = default)
        {
            network.LastUrgency = urgent;
            network.IndividualSends.Add((timestamp, online));
            if (network.RejectSend?.Invoke(destination) is { } error)
                throw error;
            if (network.RejectedStatus is { } rejection)
                throw Status(destination, rejection, """{"token":"challenge","options":["captcha"]}""");
            if (authorization is not null && network.RejectedAnonymousSends < network.RejectAnonymousSends)
            {
                network.RejectedAnonymousSends++;
                throw Status(destination, 401, "{}");
            }
            var targets = network.Clients.Values.Where(client => client.Id == destination && client != sender).ToArray();
            byte[] missing = targets.Where(target => !messages.Any(message => message.DeviceId == target.Device))
                .Select(client => client.Device.Value).ToArray();
            if (missing.Length > 0)
            {
                network.DeviceErrors++;
                throw Status(destination, 409, $$"""{"missingDevices":[{{string.Join(',', missing)}}],"extraDevices":[]}""");
            }
            byte[] stale = messages.Where(message => network.Clients[(destination, message.DeviceId)].Registration != message.RegistrationId)
                .Select(message => message.DeviceId.Value).ToArray();
            if (stale.Length > 0)
            {
                network.DeviceErrors++;
                throw Status(destination, 410, $$"""{"staleDevices":[{{string.Join(',', stale)}}]}""");
            }
            foreach (var message in messages)
            {
                var target = network.Clients[(destination, message.DeviceId)];
                await DeliverAsync(target, destination, message.Type, message.Content, timestamp, story, cancellationToken);
            }
            if (network.AfterSend is { } afterSend)
                await afterSend(destination);
            return new SendMessageResponse(false, authorization is not null);
        }

        public async Task<IReadOnlyList<ServiceId>> SendGroupMessageAsync(ReadOnlyMemory<byte> body, ulong timestamp,
            SealedSendAuthorization authorization, bool online = false, bool urgent = true,
            CancellationToken cancellationToken = default)
        {
            if (network.GroupMismatch is { } changes)
            {
                network.GroupMismatch = null;
                throw new ChatDeviceMismatchException(changes);
            }
            var payload = SealedSenderV2SentMessage.Parse(body.Span);
            network.GroupSends.Add((timestamp, online, urgent,
                payload.Recipients.Values.SelectMany(recipient => recipient.Devices).Select(target => target.DeviceId).ToArray()));
            if (authorization.Header == "group-send-token")
            {
                var token = GroupSendFullToken.Deserialize(Convert.FromBase64String(authorization.Value!));
                Assert.IsTrue(token.Verify(payload.Recipients.Keys, GroupSendDerivedKeyPair.ForExpiration(token.Expiration, network.GroupIssuer),
                    timestamp / 1000));
            }
            var mismatches = new List<ChatDeviceMismatch>();
            foreach (var (id, recipient) in payload.Recipients)
            {
                var missing = network.Clients.Values.Where(client => client.Id == id &&
                    !recipient.Devices.Any(target => target.DeviceId == client.Device)).Select(client => client.Device).ToArray();
                if (missing.Length != 0)
                    mismatches.Add(new ChatDeviceMismatch(id, missing, [], []));
            }
            if (mismatches.Count != 0)
            {
                network.DeviceErrors++;
                throw new ChatDeviceMismatchException(mismatches);
            }
            foreach (var (id, recipient) in payload.Recipients)
            {
                var ciphertext = payload.GetReceivedMessage(recipient);
                foreach (var target in recipient.Devices)
                    await DeliverAsync(network.Clients[(id, target.DeviceId)], id, ChatEnvelopeType.UnidentifiedSender, ciphertext,
                        timestamp, false, cancellationToken);
            }
            return [];
        }

        private async Task DeliverAsync(Client target, ServiceId destination, ChatEnvelopeType type, ReadOnlyMemory<byte> ciphertext, ulong timestamp,
            bool story, CancellationToken token)
        {
            var env = new Envelope
            {
                Type = (Envelope.Types.Type)type,
                DestinationServiceIdBinary = ByteString.CopyFrom(destination.ToBinary()),
                Content = ByteString.CopyFrom(ciphertext.Span),
                ClientTimestamp = timestamp,
                ServerTimestamp = timestamp + 1,
                Story = story
            };
            if (type != ChatEnvelopeType.UnidentifiedSender)
            {
                env.SourceServiceIdBinary = ByteString.CopyFrom(sender.Id.ToBinary());
                env.SourceDeviceId = (uint)sender.Device.Value;
            }
            if (network.BeforeDelivery is { } beforeDelivery)
                await beforeDelivery(env);
            target.Inbox.Add(await target.Receiver.ReceiveAsync(env, timestamp + 2, token));
        }

        private static ServiceStatusException Status(ServiceId recipient, int status, string body) =>
            MessageStatusException.Create(new ChatResponse(status, null, ["retry-after: 10"], Encoding.UTF8.GetBytes(body)), recipient);
    }
}
