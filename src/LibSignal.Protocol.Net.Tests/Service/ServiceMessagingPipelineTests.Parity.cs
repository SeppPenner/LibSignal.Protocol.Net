// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the Signal-Android v8.40.2 SignalServiceMessageSender.java and MessageDecryptor.kt ports.

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service;
using LibSignal.Service.Crypto;
using LibSignal.Service.Keys;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class ServiceMessagingPipelineTests
{
    /// <summary>Keeps recipient delivery results and retries only a rejected linked-device sync.</summary>
    [TestMethod]
    [DataRow("direct", false)]
    [DataRow("direct", true)]
    [DataRow("group", false)]
    [DataRow("group", true)]
    [DataRow("fan-out", false)]
    [DataRow("fan-out", true)]
    [DataRow("story", false)]
    [DataRow("story", true)]
    [DataRow("verified", false)]
    [DataRow("verified", true)]
    public async Task RetriesOnlyLinkedDeviceSync(string mode, bool networkError)
    {
        var network = new Network();
        var primary = network.Add();
        primary.Store.IsMultiDevice = true;
        var secondary = network.Add(primary.Identity, device: 2);
        var recipient = network.Add();
        int syncAttempts = 0;
        network.RejectSend = destination =>
        {
            if (destination != primary.Id)
                return null;
            syncAttempts++;
            if (syncAttempts > 1)
                return null;
            return networkError ? new HttpRequestException("Connection unavailable.") :
                MessageStatusException.Create(new ChatResponse(429, null, ["retry-after: 10"], null), destination);
        };
        var access = network.Endorse(primary, recipient);
        var content = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "sent" } };
        if (mode == "group")
            content.DataMessage.GroupV2 = new() { MasterKey = ByteString.CopyFrom(new byte[32]), Revision = 1 };
        var failure = await Assert.ThrowsExactlyAsync<LinkedDeviceSyncException>(() => mode switch
        {
            "direct" => primary.Sender.SendDataAsync(recipient.Id, new() { Timestamp = Timestamp, Body = "sent" }),
            "group" => primary.Sender.SendGroupAsync(Guid.NewGuid(), [recipient.Id], Timestamp, content,
                access.ForGroup, access.ForIndividual),
            "fan-out" => primary.Sender.SendIndividualFanOutAsync([recipient.Id], Timestamp, content),
            "story" => primary.Sender.SendGroupStoryAsync(Guid.NewGuid(), [recipient.Id], Timestamp,
                new SignalServiceStoryMessage(), primary.Certificate, [new(recipient.Id, ["list"], true)]),
            "verified" => primary.Sender.SendVerifiedAsync(new(recipient.Identity.Aci, recipient.Identity.Key.IdentityKey,
                Verified.Types.State.Verified, Timestamp)),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        });

        Assert.AreEqual(recipient.Id, Assert.IsInstanceOfType<SendMessageResult.Success>(failure.RecipientResults.Single()).Destination);
        Assert.AreEqual(primary.Id, failure.SyncFailure.Destination);
        Assert.AreEqual(networkError ? SendMessageResult.FailureKind.Network : SendMessageResult.FailureKind.RateLimited,
            failure.SyncFailure.Reason);
        Assert.AreEqual(1, syncAttempts);
        Assert.IsEmpty(secondary.Inbox);
        int DeliveredPayloads() => recipient.Inbox.OfType<ReceivedServiceMessage.Success>()
            .Count(message => !message.Content.HasSenderKeyDistributionMessage);
        Assert.AreEqual(1, DeliveredPayloads());
        Assert.IsInstanceOfType<SendMessageResult.Success>(await failure.RetrySyncAsync());
        Assert.AreEqual(2, syncAttempts);
        Assert.AreEqual(1, DeliveredPayloads());
        var sync = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(secondary.Inbox.Single()).Content.SyncMessage;
        if (mode == "verified")
            Assert.AreEqual(ByteString.CopyFrom(recipient.Id.ToBinary()), sync.Verified.DestinationAciBinary);
        else if (mode == "story")
        {
            Assert.IsNotNull(sync.Sent.StoryMessage);
            Assert.AreEqual(ByteString.CopyFrom(primary.Id.ToBinary()), sync.Sent.DestinationServiceIdBinary);
            Assert.AreEqual(ByteString.CopyFrom(primary.Id.ToBinary()), sync.Sent.UnidentifiedStatus.Single().DestinationServiceIdBinary);
            Assert.IsFalse(sync.Sent.UnidentifiedStatus.Single().Unidentified);
        }
        else
            Assert.AreEqual("sent", sync.Sent.Message.Body);
    }

    /// <summary>Syncs once on a multi-device account even when the group has zero successful deliveries.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task SyncsWithoutSuccessfulRecipients(bool individual, bool unregistered)
    {
        var network = new Network();
        var primary = network.Add();
        primary.Store.IsMultiDevice = true;
        var secondary = network.Add(primary.Identity, device: 2);
        ServiceId[] recipients = unregistered ? [new Aci(Guid.NewGuid()).ToServiceId()] : [];
        network.FetchingKeys = id =>
        {
            if (recipients.Contains(id))
                throw PreKeyStatusException.Create(new ChatResponse(404, null, [], null));
        };
        var content = new Content { DataMessage = new()
        {
            Timestamp = Timestamp,
            Body = "group",
            GroupV2 = new() { MasterKey = ByteString.CopyFrom(new byte[32]), Revision = 1 }
        } };
        var results = individual
            ? await primary.Sender.SendIndividualFanOutAsync(recipients, Timestamp, content)
            : await primary.Sender.SendGroupAsync(Guid.NewGuid(), recipients, Timestamp, content,
                _ => throw new AssertFailedException("No group request should be sent."));
        if (unregistered)
        {
            var failure = Assert.IsInstanceOfType<SendMessageResult.Failure>(results.Single());
            Assert.AreEqual(recipients[0], failure.Destination);
            Assert.AreEqual(SendMessageResult.FailureKind.Unregistered, failure.Reason);
        }
        else
            Assert.IsEmpty(results);
        var sent = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(secondary.Inbox.Single()).Content.SyncMessage.Sent;
        Assert.AreEqual("group", sent.Message.Body);
        Assert.IsEmpty(sent.UnidentifiedStatus);
    }

    /// <summary>Preserves both blocked-list formats for linked-device interoperability.</summary>
    [TestMethod]
    public void BlockedListWritesLegacyAndCurrentFields()
    {
        var aci = new Aci(Guid.Parse("60b6f576-c960-4ae3-9051-45f1f83e0d1b"));
        var group = ByteString.CopyFrom(new byte[32]);
        var blocked = new BlockedListMessage([new(aci, "+12025550101", Timestamp)], [new(group, Timestamp)]).ToProto();
        var id = ByteString.CopyFrom(Convert.FromHexString("60b6f576c9604ae3905145f1f83e0d1b"));
        Assert.AreEqual(id, blocked.AcisBinary.Single());
        Assert.AreEqual("+12025550101", blocked.Numbers.Single());
        Assert.AreEqual(group, blocked.GroupIds.Single());
        Assert.AreEqual(id, blocked.BlockedAcis.Single().AciBinary);
        Assert.AreEqual(Timestamp, blocked.BlockedAcis.Single().Timestamp);
        Assert.AreEqual("+12025550101", blocked.BlockedE164S.Single().E164);
        Assert.AreEqual(Timestamp, blocked.BlockedE164S.Single().Timestamp);
        Assert.AreEqual(group, blocked.BlockedGroups.Single().GroupId);
        Assert.AreEqual(Timestamp, blocked.BlockedGroups.Single().Timestamp);
    }

    /// <summary>Delivers to remaining recipients and preserves the HTTP status of the failed send.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ContinuesAfterRecipientStatusFailure(bool senderKey)
    {
        var network = new Network();
        var sender = network.Add();
        var rejected = network.Add();
        var bob = network.Add();
        var carol = network.Add();
        network.RejectSend = id => id == rejected.Id
            ? MessageStatusException.Create(new ChatResponse(508, null, [], null), id) : null;
        ServiceId[] recipients = [rejected.Id, bob.Id, carol.Id];
        var content = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "delivered" } };
        var authorization = network.Endorse(sender, rejected, bob, carol);
        var result = senderKey ? await sender.Sender.SendGroupAsync(Guid.NewGuid(), recipients, Timestamp, content,
            authorization.ForGroup, authorization.ForIndividual) :
            await sender.Sender.SendIndividualFanOutAsync(recipients, Timestamp, content);
        Assert.HasCount(3, result);
        var failure = result.OfType<SendMessageResult.Failure>().Single();
        Assert.AreEqual(rejected.Id, failure.Destination);
        Assert.AreEqual(508, Assert.IsInstanceOfType<MessageStatusException>(failure.Error).StatusCode);
        Assert.IsEmpty(rejected.Inbox);
        foreach (var receiver in new[] { bob, carol })
        {
            Assert.IsInstanceOfType<SendMessageResult.Success>(result.Single(item => item.Destination == receiver.Id));
            var payload = receiver.Inbox.OfType<ReceivedServiceMessage.Success>().Single(item => item.Content.DataMessage is not null);
            Assert.AreEqual("delivered", payload.Content.DataMessage.Body);
        }
    }

    /// <summary>Skips network work for syncs when no linked devices are registered.</summary>
    [TestMethod]
    public async Task NoteToSelfSkipsNetworkForSingleDevice()
    {
        var network = new Network();
        var primary = network.Add();
        network.FetchingKeys = _ => throw new AssertFailedException("Unexpected prekey request.");
        network.RejectSend = _ => new HttpRequestException("Offline.");
        var sent = await primary.Sender.SendDataAsync(primary.Id, new() { Timestamp = Timestamp, Body = "note" });
        Assert.IsEmpty(Assert.IsInstanceOfType<SendMessageResult.Success>(sent).Devices);
        Assert.IsInstanceOfType<SendMessageResult.Success>(await primary.Sender.SendUsernameChangeAsync());
        Assert.IsEmpty(network.IndividualSends);
    }

    /// <summary>Clears a stale multi-device flag when the server reports only the current device.</summary>
    [TestMethod]
    public async Task StopsLookingForRemovedLinkedDevices()
    {
        var network = new Network();
        var primary = network.Add();
        var recipient = network.Add();
        primary.Store.IsMultiDevice = true;
        int ownFetches = 0;
        network.FetchingKeys = id => { if (id == primary.Id) ownFetches++; };
        for (ulong i = 0; i < 3; i++)
            await primary.Sender.SendDataAsync(recipient.Id, new() { Timestamp = Timestamp + i, Body = "sent" });
        Assert.AreEqual(1, ownFetches);
        Assert.IsFalse(primary.Store.IsMultiDevice);
        Assert.HasCount(3, recipient.Inbox);
    }

    /// <summary>Includes the account's own ACI in a note-to-self transcript.</summary>
    [TestMethod]
    public async Task NoteToSelfCarriesOwnDeliveryStatus()
    {
        var network = new Network();
        var primary = network.Add();
        var linked = network.Add(primary.Identity, device: 2);
        primary.Store.IsMultiDevice = true;
        await primary.Sender.SendDataAsync(primary.Id, new() { Timestamp = Timestamp, Body = "note" });
        var sent = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(linked.Inbox.Single()).Content.SyncMessage.Sent;
        var status = sent.UnidentifiedStatus.Single();
        Assert.AreEqual(ByteString.CopyFrom(primary.Id.ToBinary()), status.DestinationServiceIdBinary);
        Assert.IsTrue(status.HasUnidentified);
        Assert.IsFalse(status.Unidentified);
    }

    /// <summary>Redistributes the same sender key after group device repair invalidates sharing.</summary>
    [TestMethod]
    public async Task RedistributesSenderKeyAfterStaleDevice()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var access = network.Endorse(alice, bob);
        var distribution = Guid.NewGuid();
        var content = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "group" } };
        await alice.Sender.SendGroupAsync(distribution, [bob.Id], Timestamp, content, access.ForGroup, access.ForIndividual);
        network.GroupMismatch = [new ChatDeviceMismatch(bob.Id, [], [], [bob.Device])];
        content.DataMessage.Timestamp++;
        await alice.Sender.SendGroupAsync(distribution, [bob.Id], Timestamp + 1, content, access.ForGroup, access.ForIndividual);
        Assert.HasCount(2, bob.Inbox.OfType<ReceivedServiceMessage.Success>().Where(item => item.Content.HasSenderKeyDistributionMessage).ToArray());
        Assert.AreEqual("group", Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Last()).Content.DataMessage.Body);
    }

    /// <summary>Shares the sender key with a replacement session using the same registration ID.</summary>
    [TestMethod]
    public async Task RechecksSessionBaseKeyAfterDistributionSend()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var access = network.Endorse(alice, bob);
        network.AfterSend = async destination =>
        {
            Assert.AreEqual(bob.Id, destination);
            network.AfterSend = null;
            var remote = bob.Id.ToProtocolAddress(bob.Device);
            await new SignalSessionBuilder(alice.Id.ToProtocolAddress(alice.Device), remote, alice.Store)
                .ProcessAsync(await bob.BundleAsync(), Now);
        };
        var content = new Content { DataMessage = new() { Timestamp = Timestamp, Body = "group" } };
        await alice.Sender.SendGroupAsync(Guid.NewGuid(), [bob.Id], Timestamp, content, access.ForGroup, access.ForIndividual);
        Assert.HasCount(2, bob.Inbox.OfType<ReceivedServiceMessage.Success>().Where(item => item.Content.HasSenderKeyDistributionMessage).ToArray());
        Assert.AreEqual("group", Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(bob.Inbox.Last()).Content.DataMessage.Body);
    }

    /// <summary>Rejects malformed outer fields before parsing the ciphertext.</summary>
    [TestMethod]
    [DataRow("source")]
    [DataRow("device")]
    [DataRow("device zero")]
    [DataRow("device 128")]
    [DataRow("unknown type")]
    [DataRow("receipt content")]
    public async Task RejectsMalformedEnvelopeFields(string field)
    {
        var network = new Network();
        var sender = network.Add();
        var target = network.Add();
        var envelope = new Envelope
        {
            Type = Envelope.Types.Type.PrekeyMessage,
            SourceServiceIdBinary = ByteString.CopyFrom(sender.Id.ToBinary()),
            SourceDeviceId = 1,
            DestinationServiceIdBinary = ByteString.CopyFrom(target.Id.ToBinary()),
            Content = ByteString.CopyFromUtf8("not a prekey message")
        };
        switch (field)
        {
            case "source": envelope.ClearSourceServiceIdBinary(); break;
            case "device": envelope.ClearSourceDeviceId(); break;
            case "device zero": envelope.SourceDeviceId = 0; break;
            case "device 128": envelope.SourceDeviceId = 128; break;
            case "unknown type": envelope.Type = (Envelope.Types.Type)123; break;
            case "receipt content": envelope.Type = Envelope.Types.Type.ServerDeliveryReceipt; break;
        }
        Assert.IsInstanceOfType<ReceivedServiceMessage.Invalid>(await target.Receiver.ReceiveAsync(envelope, Timestamp));
    }

    /// <summary>Uses the authenticated sender of a sealed sync as the source in the processed envelope.</summary>
    [TestMethod]
    public async Task ProcessesSealedSyncFromAnotherOwnDevice()
    {
        var network = new Network();
        var primary = network.Add();
        var secondary = network.Add(primary.Identity, device: 2);
        var content = new Content
        {
            SyncMessage = new() { Request = new() { Type = SyncMessage.Types.Request.Types.Type.Configuration } }
        };
        var access = SealedSenderAccess.Unrestricted(secondary.Certificate);
        await secondary.Sender.SendContentAsync(primary.Id, Timestamp, content, new(Access: access));
        var received = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(primary.Inbox.Single());
        var envelope = Envelope.Parser.ParseFrom(received.Message.Envelope);
        Assert.AreEqual(ByteString.CopyFrom(secondary.Id.ToBinary()), envelope.SourceServiceIdBinary);
        Assert.AreEqual(2u, envelope.SourceDeviceId);
        Assert.IsTrue(received.Metadata.EnvelopeMetadata.SealedSender);
    }

    /// <summary>Checks that failed content validation leaves the sender-key store empty.</summary>
    [TestMethod]
    public async Task DoesNotInstallDistributionFromInvalidContent()
    {
        var network = new Network();
        var alice = network.Add();
        var bob = network.Add();
        var sender = alice.Id.ToProtocolAddress(alice.Device);
        var id = Guid.NewGuid();
        var distribution = await new SignalGroupSessionBuilder(alice.Store).CreateAsync(sender, id);
        await alice.Sender.SendContentAsync(bob.Id, Timestamp, new Content
        {
            DataMessage = new() { Timestamp = Timestamp + 1, Body = "timestamp mismatch" },
            SenderKeyDistributionMessage = ByteString.CopyFrom(distribution.Serialize())
        });
        Assert.IsInstanceOfType<ReceivedServiceMessage.Invalid>(bob.Inbox.Single());
        Assert.IsNull(await bob.Store.LoadSenderKeyAsync(sender, id));
    }
    /// <summary>Drops unsupported routing combinations before consuming a prekey or writing a session.</summary>
    [TestMethod]
    [DataRow("missing destination")]
    [DataRow("sealed to PNI")]
    [DataRow("PNI source")]
    public async Task DropsUnsupportedRoutingBeforeDecryption(string mode)
    {
        var network = new Network();
        var sender = network.Add();
        var target = network.Add();
        var phone = network.Add();
        var pni = network.AttachPhoneIdentity(target, phone);
        var destination = mode == "sealed to PNI" ? phone : target;
        destination.UseOneTimeKeys = true;
        var source = mode == "PNI source" ? new Pni(sender.Identity.Aci.Uuid).ToServiceId() : sender.Id;
        network.BeforeDelivery = envelope =>
        {
            if (mode == "missing destination")
                envelope.ClearDestinationServiceIdBinary();
            if (mode == "PNI source")
                envelope.SourceServiceIdBinary = ByteString.CopyFrom(source.ToBinary());
            return Task.CompletedTask;
        };
        var recipient = mode == "sealed to PNI" ? pni.ToServiceId() : target.Id;
        var access = mode == "sealed to PNI" ? SealedSenderAccess.Unrestricted(sender.Certificate) : null;
        await sender.Sender.SendDataAsync(recipient, new() { Timestamp = Timestamp, Body = "ignored" }, new(Access: access));

        Assert.IsInstanceOfType<ReceivedServiceMessage.Invalid>(destination.Inbox.Single());
        Assert.IsNull(await destination.Store.LoadSessionAsync(source.ToProtocolAddress(sender.Device)));
        Assert.AreEqual(1u, (await destination.Store.GetPreKeyAsync(1)).Id);
    }

    /// <summary>Retains server delivery receipts addressed from a PNI.</summary>
    [TestMethod]
    public async Task AcceptsPniServerDeliveryReceipt()
    {
        var network = new Network();
        var recipient = network.Add();
        var receipt = new Envelope
        {
            Type = Envelope.Types.Type.ServerDeliveryReceipt,
            SourceServiceIdBinary = ByteString.CopyFrom(new Pni(Guid.NewGuid()).ToBinary()),
            DestinationServiceIdBinary = ByteString.CopyFrom(recipient.Id.ToBinary())
        };
        Assert.AreEqual(receipt, Assert.IsInstanceOfType<ReceivedServiceMessage.Empty>(
            await recipient.Receiver.ReceiveAsync(receipt, Timestamp)).Envelope);
    }

    /// <summary>Rejects a trusted certificate naming a PNI and sealed messages from the receiving device itself.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RejectsInvalidSealedSenderAddress(bool selfSend)
    {
        var network = new Network();
        var recipient = network.Add();
        var sender = selfSend ? network.Add(recipient.Identity, device: 2) : network.Add();
        var certificate = selfSend
            ? network.IssueCertificate(recipient, recipient.Id.ToString())
            : network.IssueCertificate(sender, new Pni(sender.Identity.Aci.Uuid).ToString());
        await sender.Sender.SendContentAsync(recipient.Id, Timestamp,
            new Content { DataMessage = new() { Timestamp = Timestamp, Body = "ignored" } },
            new(Access: SealedSenderAccess.Unrestricted(certificate)));
        var result = Assert.IsInstanceOfType<ReceivedServiceMessage.Undecryptable>(recipient.Inbox.Single());
        Assert.AreEqual(selfSend ? SignalProtocolError.SealedSenderSelfSend : SignalProtocolError.InvalidSealedSenderMessage,
            result.Error.Error);
        Assert.IsNull(result.RetryReceipt);
    }

    /// <summary>Offers retry receipts only to another account, and reports local maintenance for PNI and linked devices.</summary>
    [TestMethod]
    [DataRow("ACI")]
    [DataRow("PNI")]
    [DataRow("linked")]
    public async Task DecryptionFailureRoutesRetryAndMaintenance(string mode)
    {
        var network = new Network();
        var recipient = network.Add();
        var sender = mode == "linked" ? network.Add(recipient.Identity, device: 2) : network.Add();
        var phone = network.Add();
        var pni = network.AttachPhoneIdentity(recipient, phone);
        var target = mode == "PNI" ? phone : recipient;
        var destination = mode == "PNI" ? pni.ToServiceId() : recipient.Id;
        network.BeforeDelivery = _ => target.Store.RemoveSignedPreKeyAsync(1);

        await sender.Sender.SendContentAsync(destination, Timestamp,
            new Content { DataMessage = new() { Timestamp = Timestamp, Body = "missing prekey" } });
        var result = Assert.IsInstanceOfType<ReceivedServiceMessage.Undecryptable>(target.Inbox.Single());
        Assert.AreEqual(SignalProtocolError.InvalidSignedPreKeyId, result.Error.Error);
        Assert.AreEqual(mode == "ACI", result.RetryReceipt is not null);
        MessageDecryptionFollowUp? followUp = mode switch
        {
            "PNI" => MessageDecryptionFollowUp.RotatePniPreKeys,
            "linked" => MessageDecryptionFollowUp.ResetLinkedDeviceSession,
            _ => null
        };
        Assert.AreEqual(followUp, result.FollowUp);
        Assert.AreEqual(sender.Device, result.Metadata!.SourceDeviceId);
    }

    /// <summary>Suppresses retry receipts for duplicate encrypted messages.</summary>
    [TestMethod]
    public async Task DoesNotOfferRetryForDuplicate()
    {
        var network = new Network();
        var sender = network.Add();
        var recipient = network.Add();
        Envelope? replay = null;
        network.BeforeDelivery = envelope => { replay = envelope.Clone(); return Task.CompletedTask; };
        await sender.Sender.SendDataAsync(recipient.Id, new() { Timestamp = Timestamp, Body = "once" });
        Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(recipient.Inbox.Single());
        var duplicate = Assert.IsInstanceOfType<ReceivedServiceMessage.Undecryptable>(
            await recipient.Receiver.ReceiveAsync(replay!, Timestamp));
        Assert.AreEqual(SignalProtocolError.DuplicatedMessage, duplicate.Error.Error);
        Assert.IsNull(duplicate.RetryReceipt);
        Assert.IsNull(duplicate.FollowUp);
    }

    /// <summary>Registers a distribution received at the PNI for subsequent group delivery to the ACI.</summary>
    [TestMethod]
    public async Task PniDistributionIsAvailableToAciGroupCipher()
    {
        var network = new Network();
        var sender = network.Add();
        var recipient = network.Add();
        var phone = network.Add();
        var pni = network.AttachPhoneIdentity(recipient, phone);
        var distributionId = Guid.NewGuid();
        var source = sender.Id.ToProtocolAddress(sender.Device);
        var distribution = await new SignalGroupSessionBuilder(sender.Store).CreateAsync(source, distributionId);
        await sender.Sender.SendContentAsync(pni.ToServiceId(), Timestamp, new Content
        {
            SenderKeyDistributionMessage = ByteString.CopyFrom(distribution.Serialize())
        });
        Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(phone.Inbox.Single());
        Assert.IsNotNull(await recipient.Store.LoadSenderKeyAsync(source, distributionId));
        Assert.IsNull(await phone.Store.LoadSenderKeyAsync(source, distributionId));

        await sender.Sender.SendDataAsync(recipient.Id, new() { Timestamp = Timestamp + 1, Body = "start ACI session" });
        await sender.Store.MarkSenderKeySharedWithAsync(distributionId, [recipient.Id.ToProtocolAddress(recipient.Device)]);
        var authorization = network.Endorse(sender, recipient);
        await sender.Sender.SendGroupAsync(distributionId, [recipient.Id], Timestamp + 2,
            new Content { DataMessage = new() { Timestamp = Timestamp + 2, Body = "group message" } },
            authorization.ForGroup, authorization.ForIndividual);
        Assert.HasCount(2, recipient.Inbox);
        Assert.AreEqual("group message",
            Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(recipient.Inbox.Last()).Content.DataMessage.Body);
    }

}
