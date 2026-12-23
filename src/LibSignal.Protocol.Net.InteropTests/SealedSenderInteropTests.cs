// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Verifies sealed sender compatibility with official libsignal.</summary>
[TestClass]
public sealed class SealedSenderInteropTests
{
    private const string E164 = "+14155550123";
    private const uint KeyId = 0x1234;
    private const ulong Expires = 1_900_000_000_000;
    private static readonly Timestamp ValidationTime = new(Expires - 1);
    private static readonly byte[] Plaintext = [0, 0x80, 5, 0xff];

    /// <summary>Crosses both certificate types between implementations, including revocation and expiry.</summary>
    [TestMethod]
    [DataRow(KeyId, true)]
    [DataRow(0xDEADC357u, false)]
    public async Task Certificates(uint keyId, bool valid)
    {
        var local = new NetParty();
        var (root, sender) = Issue(local.Address, local.Identity.PublicKey, keyId);
        JsonElement verified = await Oracle.Instance.callAsync("validateSealedSenderCertificates", new
        {
            trustRoot = root.Serialize(), server = sender.Signer.Serialize(), sender = sender.Serialize(),
            timestamp = Expires,
        });
        Assert.IsTrue(verified.GetProperty("serverSignature").GetBoolean());
        Assert.AreEqual(valid, verified.GetProperty("senderValid").GetBoolean());
        Assert.AreEqual(keyId, verified.GetProperty("keyId").GetUInt32());
        Assert.AreEqual(local.Address.Name, verified.GetProperty("senderUuid").GetString());
        Assert.AreEqual(E164, verified.GetProperty("senderE164").GetString());
        Assert.AreEqual(local.Address.DeviceId.Value, verified.GetProperty("deviceId").GetByte());
        Assert.AreEqual(Expires, verified.GetProperty("expires").GetUInt64());
        CollectionAssert.AreEqual(sender.Signer.Serialize(), verified.GetProperty("embeddedServer").GetBytesFromBase64());

        JsonElement issued = await IssueOfficialAsync(local.Address, local.Identity.PublicKey.Serialize(), keyId);
        var officialRoot = PublicKey.Deserialize(issued.GetProperty("trustRoot").GetBytesFromBase64());
        byte[] serverBytes = issued.GetProperty("server").GetBytesFromBase64();
        byte[] senderBytes = issued.GetProperty("sender").GetBytesFromBase64();
        var officialServer = ServerCertificate.Deserialize(serverBytes);
        var officialSender = SenderCertificate.Deserialize(senderBytes);
        Assert.AreEqual(valid, officialServer.Validate(officialRoot));
        Assert.AreEqual(valid, officialSender.Validate(officialRoot, new Timestamp(Expires)));
        Assert.IsFalse(officialSender.Validate(officialRoot, new Timestamp(Expires + 1)));
        Assert.AreEqual(local.Identity.PublicKey, officialSender.Key);
        Assert.AreEqual(local.Address.DeviceId, officialSender.SenderDeviceId);
        CollectionAssert.AreEqual(serverBytes, officialSender.Signer.Serialize());
        CollectionAssert.AreEqual(senderBytes, officialSender.Serialize());
    }

    /// <summary>Checks official and C# v1 decryption results for prekey and regular session messages.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task V1(bool fromNetFirst)
    {
        var net = new NetParty();
        var official = await OfficialParty.createAsync();
        if (fromNetFirst)
            await net.processPreKeyBundleAsync(official.Address, await official.createPreKeyBundleAsync());
        else
            await official.processPreKeyBundleAsync(net.Address, await net.createPreKeyBundleAsync());

        var (netRoot, netCertificate) = Issue(net.Address, net.Identity.PublicKey);
        JsonElement issued = await IssueOfficialAsync(official.Address, official.IdentityKey);
        var officialRoot = PublicKey.Deserialize(issued.GetProperty("trustRoot").GetBytesFromBase64());
        byte[] officialCertificate = issued.GetProperty("sender").GetBytesFromBase64();

        if (fromNetFirst)
        {
            await SendNetV1Async(net, official, netRoot, netCertificate, CiphertextMessageType.PreKey);
            await SendOfficialV1Async(net, official, officialRoot, officialCertificate, CiphertextMessageType.Whisper);
        }
        else
        {
            await SendOfficialV1Async(net, official, officialRoot, officialCertificate, CiphertextMessageType.PreKey);
            await SendNetV1Async(net, official, netRoot, netCertificate, CiphertextMessageType.Whisper);
        }
    }

    /// <summary>Compares independent USMC construction and deserialization on both sides.</summary>
    [TestMethod]
    [DataRow(0u, false)]
    [DataRow(1u, true)]
    [DataRow(2u, true)]
    [DataRow(uint.MaxValue, true)]
    public async Task UsmcSerialization(uint hint, bool includeGroup)
    {
        var net = new NetParty();
        var (_, certificate) = Issue(net.Address, net.Identity.PublicKey);
        byte[]? groupId = includeGroup ? [0, 0x80, 0xff] : null;
        var content = UnidentifiedSenderMessageContent.Create(ErrorContent(), certificate, (ContentHint)hint, groupId);
        JsonElement parsed = await Oracle.Instance.callAsync("parseUsmc", new { serialized = content.Serialize() });
        AssertUsmc(content, parsed);
        JsonElement created = await Oracle.Instance.callAsync("createUsmc", new
        {
            ciphertext = content.GetContents(), certificate = certificate.Serialize(), contentHint = hint, groupId,
        });
        AssertUsmc(content, created);
        byte[] officialBytes = created.GetProperty("serialized").GetBytesFromBase64();
        var officialContent = UnidentifiedSenderMessageContent.Deserialize(officialBytes);
        CollectionAssert.AreEqual(officialBytes, officialContent.Serialize());
        Assert.AreEqual((ContentHint)hint, officialContent.ContentHint);
        CollectionAssert.AreEqual(groupId, officialContent.GetGroupId());
    }

    /// <summary>Crosses a v2 message through native fan-out and decryption for two accounts and three devices.</summary>
    [TestMethod]
    public async Task V2FromNet()
    {
        var sender = new NetParty();
        var first = await OfficialParty.createAsync();
        var linked = await OfficialParty.createAsync(new ProtocolAddress(first.Address.Name, new DeviceId(42)), 16383, first);
        var second = await OfficialParty.createAsync();
        OfficialParty[] recipients = [first, linked, second];
        Guid distributionId = Guid.NewGuid();
        byte[] distribution = (await GroupCipher.CreateDistributionAsync(sender.Address, distributionId, sender.Store)).Serialize();
        object senderAddress = OfficialParty.EncodeAddress(sender.Address);
        foreach (var recipient in recipients)
        {
            await sender.processPreKeyBundleAsync(recipient.Address, await recipient.createPreKeyBundleAsync());
            await Oracle.Instance.callAsync("processSenderKeyDistribution",
                new { recipient.Name, senderAddress, message = distribution });
        }

        var (_, certificate) = Issue(sender.Address, sender.Identity.PublicKey);
        var groupMessage = await GroupCipher.EncryptAsync(sender.Store, sender.Address, distributionId, Plaintext);
        var content = UnidentifiedSenderMessageContent.Create(groupMessage, certificate, ContentHint.Implicit, [0, 42, 0xff]);
        var destinations = recipients.Select(recipient => recipient.Address).ToArray();
        ServiceId[] excluded = [new Pni(Guid.NewGuid()).ToServiceId(), new Aci(Guid.NewGuid()).ToServiceId()];
        byte[] ciphertext = await SealedSender.EncryptMultiRecipientAsync(destinations,
            sender.Store.SessionStore.LoadExistingSessions(destinations), excluded, content, sender.Store);
        var parsed = SealedSenderV2SentMessage.Parse(ciphertext);
        JsonElement official = await Oracle.Instance.callAsync("fanOutSealedSender", new { ciphertext });
        AssertFanOut(parsed, official, excluded);
        foreach (var recipient in recipients)
        {
            var service = ServiceId.Parse(recipient.Address.Name)!.Value;
            CollectionAssert.Contains(parsed.Recipients[service].Devices.ToArray(),
                new SealedSenderV2Device(recipient.Address.DeviceId, (ushort)recipient.RegistrationId));
            var nativeRecipient = official.GetProperty("recipients").EnumerateArray()
                .Single(x => x.GetProperty("serviceId").GetString() == recipient.Address.Name);
            byte[] delivered = nativeRecipient.GetProperty("ciphertext").GetBytesFromBase64();
            JsonElement decrypted = await Oracle.Instance.callAsync("sealedSenderDecryptToUsmc",
                new { recipient.Name, ciphertext = delivered });
            AssertUsmc(content, decrypted);
            JsonElement inner = await Oracle.Instance.callAsync("groupDecrypt", new
            {
                recipient.Name, senderAddress, ciphertext = decrypted.GetProperty("ciphertext").GetBytesFromBase64(),
            });
            CollectionAssert.AreEqual(Plaintext, inner.GetProperty("plaintext").GetBytesFromBase64());
        }
    }

    /// <summary>Parses an official v2 SentMessage and delivers it to each C# recipient device.</summary>
    [TestMethod]
    public async Task V2FromOfficial()
    {
        var sender = await OfficialParty.createAsync();
        var first = new NetParty();
        var linked = new NetParty(new ProtocolAddress(first.Address.Name, new DeviceId(3)), first.Identity, 12345);
        var second = new NetParty(new Pni(Guid.NewGuid()).ToServiceId().ToProtocolAddress(new DeviceId(1)));
        NetParty[] recipients = [first, linked, second];
        Guid distributionId = Guid.NewGuid();
        JsonElement distribution = await Oracle.Instance.callAsync("senderKeyDistribution", new { sender.Name, distributionId });
        var distributionMessage = SenderKeyDistributionMessage.Deserialize(distribution.GetProperty("message").GetBytesFromBase64());
        foreach (var recipient in recipients)
        {
            await sender.processPreKeyBundleAsync(recipient.Address, await recipient.createPreKeyBundleAsync());
            await GroupCipher.ProcessDistributionAsync(sender.Address, distributionMessage, recipient.Store);
        }

        JsonElement issued = await IssueOfficialAsync(sender.Address, sender.IdentityKey);
        byte[] certificate = issued.GetProperty("sender").GetBytesFromBase64();
        JsonElement created = await Oracle.Instance.callAsync("groupEncryptUsmc", new
        {
            sender.Name, distributionId, plaintext = Plaintext, certificate, contentHint = (uint)ContentHint.Resendable,
            groupId = new byte[] { 0, 0x80, 0x42 },
        });
        byte[] serialized = created.GetProperty("serialized").GetBytesFromBase64();
        ServiceId[] excluded = [new Aci(Guid.NewGuid()).ToServiceId(), new Pni(Guid.NewGuid()).ToServiceId()];
        JsonElement sent = await Oracle.Instance.callAsync("sealedSenderEncryptMultiRecipient", new
        {
            sender.Name, recipients = recipients.Select(recipient => OfficialParty.EncodeAddress(recipient.Address)).ToArray(),
            excludedRecipients = excluded.Select(id => id.ToString()).ToArray(), serialized,
        });
        byte[] ciphertext = sent.GetProperty("ciphertext").GetBytesFromBase64();
        var parsed = SealedSenderV2SentMessage.Parse(ciphertext);
        AssertFanOut(parsed, await Oracle.Instance.callAsync("fanOutSealedSender", new { ciphertext }), excluded);
        foreach (var recipient in recipients)
        {
            var serviceId = ServiceId.Parse(recipient.Address.Name)!.Value;
            var target = parsed.Recipients[serviceId];
            CollectionAssert.Contains(target.Devices.ToArray(),
                new SealedSenderV2Device(recipient.Address.DeviceId, (ushort)recipient.RegistrationId));
            var decrypted = await SealedSender.DecryptToUsmcAsync(parsed.GetReceivedMessage(target), recipient.Store);
            AssertUsmc(decrypted, created);
            Assert.IsTrue(decrypted.SenderCertificate.Validate(
                PublicKey.Deserialize(issued.GetProperty("trustRoot").GetBytesFromBase64()), ValidationTime));
            CollectionAssert.AreEqual(Plaintext,
                await GroupCipher.DecryptAsync(decrypted.GetContents(), recipient.Store, sender.Address));
        }
    }

    private static async Task SendNetV1Async(NetParty sender, OfficialParty recipient, PublicKey trustRoot,
        SenderCertificate certificate, CiphertextMessageType type)
    {
        byte[] ciphertext = await SealedSender.EncryptAsync(recipient.Address, certificate, Plaintext, sender.Store,
            DateTimeOffset.UtcNow);
        JsonElement usmc = await Oracle.Instance.callAsync("sealedSenderDecryptToUsmc", new { recipient.Name, ciphertext });
        Assert.AreEqual((uint)type, usmc.GetProperty("type").GetUInt32());
        JsonElement result = await Oracle.Instance.callAsync("sealedSenderDecryptMessage", new
        {
            recipient.Name, ciphertext, trustRoot = trustRoot.Serialize(), timestamp = ValidationTime.EpochMilliseconds,
            localE164 = (string?)null,
        });
        CollectionAssert.AreEqual(Plaintext, result.GetProperty("plaintext").GetBytesFromBase64());
        Assert.AreEqual(sender.Address.Name, result.GetProperty("senderUuid").GetString());
        Assert.AreEqual(sender.Address.Name, result.GetProperty("senderAci").GetString());
        Assert.AreEqual(E164, result.GetProperty("senderE164").GetString());
        Assert.AreEqual(sender.Address.DeviceId.Value, result.GetProperty("deviceId").GetByte());
    }

    private static async Task SendOfficialV1Async(NetParty recipient, OfficialParty sender, PublicKey trustRoot,
        byte[] certificate, CiphertextMessageType type)
    {
        JsonElement sent = await Oracle.Instance.callAsync("sealedSenderEncryptMessage", new
        {
            sender.Name, certificate, plaintext = Plaintext, remoteAddress = OfficialParty.EncodeAddress(recipient.Address),
        });
        byte[] ciphertext = sent.GetProperty("ciphertext").GetBytesFromBase64();
        Assert.AreEqual(type, (await SealedSender.DecryptToUsmcAsync(ciphertext, recipient.Store)).MessageType);
        var result = await SealedSender.DecryptAsync(ciphertext, trustRoot, ValidationTime, null, recipient.Address,
            recipient.Store);
        CollectionAssert.AreEqual(Plaintext, result.Message);
        Assert.AreEqual(sender.Address.Name, result.SenderUuid);
        Assert.AreEqual(E164, result.SenderE164);
        Assert.AreEqual(sender.Address.DeviceId, result.DeviceId);
    }

    private static PlaintextContent ErrorContent() => PlaintextContent.FromDecryptionError(
        DecryptionErrorMessage.ForOriginal([], CiphertextMessageType.SenderKey, ValidationTime, 5));

    private static (PublicKey Root, SenderCertificate Sender) Issue(ProtocolAddress address, PublicKey identity,
        uint keyId = KeyId)
    {
        var root = KeyPair.Generate();
        var server = KeyPair.Generate();
        var serverCertificate = ServerCertificate.Create(keyId, server.PublicKey, root.PrivateKey);
        return (root.PublicKey, SenderCertificate.Create(address.Name, E164, identity, address.DeviceId,
            new Timestamp(Expires), serverCertificate, server.PrivateKey));
    }

    private static Task<JsonElement> IssueOfficialAsync(ProtocolAddress address, byte[] identityKey, uint keyId = KeyId) =>
        Oracle.Instance.callAsync("createSealedSenderCertificates", new
        {
            senderUuid = address.Name, senderE164 = E164, deviceId = address.DeviceId.Value,
            identityKey, expires = Expires, keyId,
        });

    private static void AssertUsmc(UnidentifiedSenderMessageContent content, JsonElement official)
    {
        CollectionAssert.AreEqual(content.Serialize(), official.GetProperty("serialized").GetBytesFromBase64());
        CollectionAssert.AreEqual(content.GetContents(), official.GetProperty("ciphertext").GetBytesFromBase64());
        CollectionAssert.AreEqual(content.SenderCertificate.Serialize(), official.GetProperty("certificate").GetBytesFromBase64());
        Assert.AreEqual((uint)content.MessageType, official.GetProperty("type").GetUInt32());
        Assert.AreEqual((uint)content.ContentHint, official.GetProperty("contentHint").GetUInt32());
        JsonElement group = official.GetProperty("groupId");
        CollectionAssert.AreEqual(content.GetGroupId(), group.ValueKind == JsonValueKind.Null ? null : group.GetBytesFromBase64());
    }

    private static void AssertFanOut(SealedSenderV2SentMessage parsed, JsonElement official, ServiceId[] excluded)
    {
        var nativeRecipients = official.GetProperty("recipients").EnumerateArray().ToArray();
        Assert.AreEqual(parsed.Recipients.Count - excluded.Length, nativeRecipients.Length);
        CollectionAssert.AreEqual(excluded.Select(id => id.ToString()).ToArray(),
            official.GetProperty("excluded").EnumerateArray().Select(id => id.GetString()).ToArray());
        foreach (var id in excluded)
            Assert.IsEmpty(parsed.Recipients[id].Devices);
        foreach (JsonElement recipient in nativeRecipients)
        {
            var id = ServiceId.Parse(recipient.GetProperty("serviceId").GetString()!)!.Value;
            var target = parsed.Recipients[id];
            CollectionAssert.AreEqual(target.Devices.Select(x => x.DeviceId.Value).ToArray(),
                recipient.GetProperty("deviceIds").EnumerateArray().Select(id => id.GetByte()).ToArray());
            CollectionAssert.AreEqual(target.Devices.Select(x => x.RegistrationId).ToArray(),
                recipient.GetProperty("registrationIds").EnumerateArray().Select(id => id.GetUInt16()).ToArray());
            CollectionAssert.AreEqual(parsed.GetReceivedMessage(target), recipient.GetProperty("ciphertext").GetBytesFromBase64());
        }
    }
}
