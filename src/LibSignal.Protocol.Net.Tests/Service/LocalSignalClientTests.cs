// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Attest;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Provisioning;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Cds;
using LibSignal.Service.Crypto;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Keys;
using LibSignal.Service.Link;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.MockServer;
using LibSignal.Service.Proto;
using LibSignal.Service.Registration;
using LibSignal.Service.Provisioning;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Profiles;
using LibSignal.Service.Storage;
using LibSignal.Service.Svr;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using ServiceSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the public C# client workflows against the loopback Signal service.</summary>
[TestClass]
public sealed partial class LocalSignalClientTests
{
    /// <summary>Registers two devices and exchanges encrypted data, receipts, and message updates over chat.</summary>
    [TestMethod]
    public async Task ExchangesDirectMessagesOverChat()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        Assert.AreEqual(2, server.AccountCount);
        var counts = await bob.Keys.GetPreKeyCountsAsync(ServiceIdKind.Aci, token);
        Assert.AreEqual(100u, counts.Count);
        Assert.AreEqual(100u, counts.PqCount);
        var pniCounts = await bob.Keys.GetPreKeyCountsAsync(ServiceIdKind.Pni, token);
        Assert.AreEqual(new PreKeyCounts(100, 100), pniCounts);
        var pni = bob.Stores.Pni!.Value.ToServiceId();
        var pniBundle = await alice.Keys.GetPreKeyAsync(pni, bob.Device, token);
        var pniIdentity = await bob.Stores.PniStore!.GetIdentityKeyPairAsync();
        Assert.AreEqual(pniIdentity.IdentityKey, pniBundle.IdentityKey);
        Assert.IsNotNull(pniBundle.PreKey);
        Assert.AreEqual(new PreKeyCounts(99, 99), await bob.Keys.GetPreKeyCountsAsync(ServiceIdKind.Pni, token));
        Assert.AreEqual(counts, await bob.Keys.GetPreKeyCountsAsync(ServiceIdKind.Aci, token));
        var bobStore = bob.Stores.AciStore;
        await bob.Keys.CheckRepeatedUseKeysConsistencyAsync(ServiceIdKind.Aci,
            (await bobStore.GetIdentityKeyPairAsync()).IdentityKey, (await bobStore.LoadSignedPreKeysAsync()).Single(),
            (await bobStore.LoadLastResortKyberPreKeysAsync()).Single(), token);

        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        Assert.IsInstanceOfType<SendMessageResult.Success>(
            await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = timestamp, Body = "Hello Bob" }, cancellationToken: token));
        Assert.AreEqual(1, server.PendingDeliveries(bob.Id, bob.Device));
        var first = await bob.ReceiveAsync(token);
        Assert.AreEqual("Hello Bob", first.Content.DataMessage.Body);
        Assert.AreEqual(alice.Id, first.Metadata.EnvelopeMetadata.SourceServiceId);
        Assert.IsFalse(first.Metadata.EnvelopeMetadata.SealedSender);
        Assert.AreEqual(CiphertextMessageType.PreKey, first.Metadata.EnvelopeMetadata.CiphertextMessageType);
        var remaining = await bob.Keys.GetPreKeyCountsAsync(ServiceIdKind.Aci, token);
        Assert.AreEqual(counts.Count - 1, remaining.Count);
        Assert.AreEqual(counts.PqCount - 1, remaining.PqCount);
        Assert.AreEqual(0, server.PendingDeliveries(bob.Id, bob.Device));

        Assert.IsInstanceOfType<SendMessageResult.Success>(await bob.Sender.SendDataAsync(alice.Id,
            new() { Timestamp = timestamp + 1, Body = "Hello Alice" }, new(Access: SealedSenderAccess.Unrestricted(bob.Certificate)), token));
        var response = await alice.ReceiveAsync(token);
        Assert.AreEqual("Hello Alice", response.Content.DataMessage.Body);
        Assert.AreEqual(bob.Id, response.Metadata.EnvelopeMetadata.SourceServiceId);
        Assert.IsTrue(response.Metadata.EnvelopeMetadata.SealedSender);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendReceiptAsync(bob.Id,
            new(ReceiptMessage.Types.Type.Read, [timestamp + 1], timestamp + 2), cancellationToken: token));
        var receipt = (await bob.ReceiveAsync(token)).Content.ReceiptMessage;
        Assert.AreEqual(ReceiptMessage.Types.Type.Read, receipt.Type);
        CollectionAssert.AreEqual(new[] { timestamp + 1 }, receipt.Timestamp);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await bob.Sender.SendTypingAsync(alice.Id,
            new(TypingMessage.Types.Action.Started, timestamp + 3), cancellationToken: token));
        Assert.AreEqual(TypingMessage.Types.Action.Started, (await alice.ReceiveAsync(token)).Content.TypingMessage.Action);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = timestamp + 4, Reaction = new("👍", false, bob.Stores.Aci, timestamp + 1) }, cancellationToken: token));
        var reaction = SignalServiceDataMessage.FromProto((await bob.ReceiveAsync(token)).Content.DataMessage).Reaction;
        Assert.AreEqual(new SignalServiceReaction("👍", false, bob.Stores.Aci, timestamp + 1), reaction);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendEditAsync(bob.Id,
            new(timestamp, new() { Timestamp = timestamp + 5, Body = "Hello again Bob" }), cancellationToken: token));
        var edit = (await bob.ReceiveAsync(token)).Content.EditMessage;
        Assert.AreEqual(timestamp, edit.TargetSentTimestamp);
        Assert.AreEqual("Hello again Bob", edit.DataMessage.Body);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = timestamp + 6, RemoteDeleteTimestamp = timestamp }, cancellationToken: token));
        Assert.AreEqual(timestamp, (await bob.ReceiveAsync(token)).Content.DataMessage.Delete.TargetSentTimestamp);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await bob.Sender.SendDataAsync(alice.Id,
            new()
            {
                Timestamp = timestamp + 7, ExpiresInSeconds = 120, ExpireTimerVersion = 2,
                Flags = (uint)DataMessage.Types.Flags.ExpirationTimerUpdate
            }, cancellationToken: token));
        var timer = SignalServiceDataMessage.FromProto((await alice.ReceiveAsync(token)).Content.DataMessage);
        Assert.IsTrue(timer.IsExpirationUpdate);
        Assert.AreEqual(120u, timer.ExpiresInSeconds);
        Assert.AreEqual(2u, timer.ExpireTimerVersion);
        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = timestamp + 8, Body = "Sealed reply" }, new(Access: SealedSenderAccess.Unrestricted(alice.Certificate)), token));
        var sealedReply = await bob.ReceiveAsync(token);
        Assert.AreEqual("Sealed reply", sealedReply.Content.DataMessage.Body);
        Assert.IsTrue(sealedReply.Metadata.EnvelopeMetadata.SealedSender);
        Assert.IsInstanceOfType<SendMessageResult.Success>(await bob.Sender.SendReceiptAsync(alice.Id,
            new(ReceiptMessage.Types.Type.Delivery, [timestamp + 8], timestamp + 9), cancellationToken: token));
        var delivered = (await alice.ReceiveAsync(token)).Content.ReceiptMessage;
        Assert.AreEqual(ReceiptMessage.Types.Type.Delivery, delivered.Type);
        CollectionAssert.AreEqual(new[] { timestamp + 8 }, delivered.Timestamp);
        Assert.AreEqual(0, server.PendingDeliveries(alice.Id, alice.Device));
        Assert.AreEqual(0, server.PendingDeliveries(bob.Id, bob.Device));
    }

    /// <summary>Provisions a second device and receives encrypted transcripts and read sync messages on it.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task LinksDeviceAndSyncsMessages(bool hybrid)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        Assert.IsFalse(alice.Stores.IsMultiDevice);
        await using var linked = await alice.LinkAsync(server, token, hybrid);
        Assert.AreEqual(2, server.AccountCount);
        Assert.AreEqual(alice.Stores.Aci, linked.Stores.Aci);
        CollectionAssert.AreEqual(alice.LinkAccount.ProfileKey.Serialize(),
            linked.LinkAccount.ProfileKey.Serialize());
        var devices = await alice.Links.GetDevicesAsync(token);
        Assert.HasCount(2, devices);
        var secondary = devices[1];
        Assert.AreEqual(linked.Device, secondary.Id);
        Assert.AreEqual("Desktop", System.Text.Encoding.UTF8.GetString(DeviceNameCipher.Decrypt(
            secondary.EncryptedName.Span, alice.LinkAccount.AciIdentity.PrivateKey)!));

        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var sent = Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = timestamp, Body = "A linked transcript" },
            new(Access: SealedSenderAccess.Unrestricted(alice.Certificate)), cancellationToken: token));
        Assert.IsTrue(sent.NeedsSync);
        Assert.AreEqual(1, server.PendingDeliveries(bob.Id, bob.Device));
        Assert.AreEqual(1, server.PendingDeliveries(linked.Id, linked.Device));
        Assert.AreEqual("A linked transcript", (await bob.ReceiveAsync(token)).Content.DataMessage.Body);
        var transcript = (await linked.ReceiveAsync(token)).Content.SyncMessage.Sent;
        Assert.AreEqual(bob.Id, ServiceId.ParseBinary(transcript.DestinationServiceIdBinary.Span));
        Assert.AreEqual("A linked transcript", transcript.Message.Body);
        Assert.AreEqual(timestamp, transcript.Timestamp);

        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendSyncAsync(
            SignalServiceSyncMessage.ForRead([new(bob.Stores.Aci, timestamp)]), timestamp + 1, cancellationToken: token));
        var read = (await linked.ReceiveAsync(token)).Content.SyncMessage.Read[0];
        Assert.AreEqual(timestamp, read.Timestamp);
        Assert.AreEqual(bob.Id, ServiceId.ParseBinary(read.SenderAciBinary.Span));
        using var contacts = new MemoryStream();
        using (var writer = new DeviceContactsWriter(contacts, leaveOpen: true))
            writer.Write(new DeviceContact(bob.Stores.Aci, "+12025550102") { Name = "Bob", ExpireTimer = 120 });
        contacts.Position = 0;
        using var attachment = new SignalServiceAttachmentStream(contacts, contacts.Length, "application/octet-stream");
        Assert.IsInstanceOfType<SendMessageResult.Success>(
            await alice.Sender.SendContactsAsync(attachment, complete: true, cancellationToken: token));
        var sync = (await linked.ReceiveAsync(token)).Content.SyncMessage.Contacts;
        Assert.IsTrue(sync.Complete);
        var pointer = SignalServiceAttachmentPointer.FromProto(sync.Blob);
        using var contactsPlaintext = new MemoryStream(await linked.DownloadAsync(pointer,
            new AttachmentCipherInputStream.IntegrityCheck(pointer.Digest!.Span), token));
        var contact = new DeviceContactsReader(contactsPlaintext).Contacts().Single();
        Assert.AreEqual(bob.Stores.Aci, contact.Aci);
        Assert.AreEqual("Bob", contact.Name);
        Assert.AreEqual(120u, contact.ExpireTimer);
        Assert.AreEqual(0, server.PendingDeliveries(linked.Id, linked.Device));
        await alice.Links.RemoveDeviceAsync(linked.Device, token);
        Assert.HasCount(1, await alice.Links.GetDevicesAsync(token));
        if (hybrid)
        {
            byte[] firstEntry = alice.LinkingSecrets;
            await using var second = await alice.LinkAsync(server, token, hybrid: true);
            Assert.AreEqual(128, alice.LinkingSecrets.Length);
            CollectionAssert.AreEqual(firstEntry, alice.LinkingSecrets[..64]);
            CollectionAssert.AreNotEqual(firstEntry, alice.LinkingSecrets[64..]);
        }
    }

    /// <summary>Transmits an attachment pointer and verifies both integrity checks during CDN retrieval.</summary>
    [TestMethod]
    public async Task ExchangesAttachmentWithDigestAndIncrementalMac()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        var plaintext = new byte[150_000];
        new Random(172).NextBytes(plaintext);
        using var attachment = new SignalServiceAttachmentStream(new MemoryStream(plaintext), plaintext.Length,
            "application/octet-stream") { FileName = "payload.bin", IsFastStart = true };
        using var ordinary = new SignalServiceAttachmentStream(new MemoryStream(plaintext), plaintext.Length,
            "application/octet-stream");

        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = timestamp, Attachments = [attachment, ordinary] }, cancellationToken: token));
        var pointers = (await bob.ReceiveAsync(token)).Content.DataMessage.Attachments;
        Assert.HasCount(2, pointers);
        var wire = pointers[0];
        Assert.IsTrue(wire.HasIncrementalMac);
        Assert.IsTrue(wire.HasChunkSize);
        Assert.IsFalse(pointers[1].HasIncrementalMac);
        Assert.IsFalse(pointers[1].HasChunkSize);
        var pointer = SignalServiceAttachmentPointer.FromProto(wire);
        Assert.AreEqual("payload.bin", pointer.FileName);
        Assert.IsTrue(pointer.IncrementalMacChunkSize > 0);
        var remoteId = Assert.IsInstanceOfType<SignalServiceAttachmentRemoteId.V4>(pointer.RemoteId);
        CollectionAssert.AreEqual(pointer.Digest!.ToByteArray(), server.GetAttachmentDigest(remoteId.CdnKey));
        var integrity = new AttachmentCipherInputStream.IntegrityCheck(pointer.Digest!.Span, SHA256.HashData(plaintext));
        CollectionAssert.AreEqual(plaintext, await bob.DownloadAsync(pointer, integrity, token));

        byte[] alteredMac = pointer.IncrementalDigest!.ToByteArray();
        alteredMac[0] ^= 1;
        wire.IncrementalMac = ByteString.CopyFrom(alteredMac);
        var altered = SignalServiceAttachmentPointer.FromProto(wire);
        await Assert.ThrowsExactlyAsync<CryptographicException>(() => bob.DownloadAsync(altered, integrity, token));

        byte[] alteredDigest = pointer.Digest.ToByteArray();
        alteredDigest[0] ^= 1;
        await Assert.ThrowsExactlyAsync<CryptographicException>(() => bob.DownloadAsync(pointer,
            new AttachmentCipherInputStream.IntegrityCheck(alteredDigest), token));
    }

    private sealed class Client : IAsyncDisposable
    {
        private readonly HttpClient http;
        private readonly ServiceSocket anonymous;
        private readonly ServiceSocket authenticated;
        private readonly SignalServiceMessageReceiver receiver;
        private readonly SignalNetworkOptions options;
        private readonly SignalGrpcClient grpc;
        private IAsyncEnumerator<ChatEvent>? deliveries;

        private Client(LocalSignalServer server, HttpClient http, InMemorySignalServiceDataStore stores,
            string password, DeviceId device, SignalNetworkOptions options, ProvisioningAccount linkAccount)
        {
            this.http = http;
            Stores = stores;
            Device = device;
            LinkAccount = linkAccount;
            this.options = options;
            var chat = new UriBuilder(server.Authority) { Scheme = "wss", Path = "/v1/websocket/" }.Uri;
            anonymous = new(token => ChatConnection.ConnectAsync(chat, new(), options, token), identified: false);
            var auth = new ChatConnectionOptions { Credentials = SignalCredentials.ForDevice(stores.Aci, device, password) };
            authenticated = new(token => ChatConnection.ConnectAsync(chat, auth, options, token), identified: true);
            grpc = new SignalNetwork(SignalEnvironment.Production, options)
                .CreateGrpcClientForEndpoint(new SignalServiceEndpoint(server.Authority), auth);
            Links = new LinkDeviceApi(authenticated, grpc);
            Keys = new KeysApi(authenticated, anonymous);
            Socket = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient> { [0] = http, [3] = http },
                () => auth.Credentials, "local-test");
            Profiles = new ProfileService(authenticated, anonymous, server.ZkGroupPublicParams);
            Groups = new GroupsV2Service(new GroupsV2Api(authenticated, Socket), new(server.ZkGroupPublicParams), 32);
            var network = new SignalNetwork(SignalEnvironment.Production, options);
            var enclaveKey = server.EnclavePublicKey;
            Task<EnclaveConnection> ConnectEnclaveAsync(string path, EnclaveAuth credentials, CancellationToken token) =>
                network.ConnectEnclaveAsync(new UriBuilder(server.Authority) { Scheme = "wss", Path = path }.Uri,
                    credentials, evidence => EnclaveHandshake.StartWithPinnedKey(evidence.Span, enclaveKey), token);
            var discovery = new CdsiV2Service(async (credentials, token) =>
                new CdsiClient(await ConnectEnclaveAsync("/enclave/cdsi", credentials, token)));
            var svr = new SecureValueRecoveryV2(authenticated, LocalSignalServer.SvrGroupId, async (credentials, token) =>
                new Svr2Client(await ConnectEnclaveAsync("/enclave/svr2", credentials, token)));
            Account = new SignalServiceAccountManager(new AccountApi(authenticated, grpc), Links, Profiles,
                svr: svr, cdsi: discovery, authenticated: authenticated, usernames: new UsernameApi(anonymous));
            Storage = new StorageService(new StorageServiceApi(authenticated, Socket),
                new StorageKey(linkAccount.Entropy!.DeriveSvrKey().DeriveStorageServiceKey()));
            Sender = new SignalServiceMessageSender(stores, device, new MessageApi(authenticated, anonymous), Keys,
                new AttachmentUploader(authenticated, new CdnUploads(Socket)));
            receiver = new SignalServiceMessageReceiver(stores, device, [server.SenderTrustRoot], Socket);
        }

        internal DeviceId Device { get; }
        internal InMemorySignalServiceDataStore Stores { get; }
        internal ServiceId Id => Stores.Aci.ToServiceId();
        internal KeysApi Keys { get; }
        internal PushServiceSocket Socket { get; }
        internal ProfileService Profiles { get; }
        internal GroupsV2Service Groups { get; }
        internal SignalServiceAccountManager Account { get; }
        internal StorageService Storage { get; }
        internal LinkDeviceApi Links { get; }
        internal ProvisioningAccount LinkAccount { get; }
        internal SignalServiceMessageSender Sender { get; }
        internal SenderCertificate Certificate { get; private set; } = null!;

        internal static async Task<Client> RegisterAsync(LocalSignalServer server, string number, CancellationToken token)
        {
            var options = new SignalNetworkOptions { Tls = server.Trust, UseIpv6 = false, UseDnsOverHttps = false };
            var network = new SignalNetwork(SignalEnvironment.Production, options);
            var http = network.CreateHttpClient(new SignalServiceEndpoint(server.Authority));
            Client? client = null;
            try
            {
                var socket = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient>(), () => null, "local-test");
                var session = await ServiceRegistrationSession.StartAsync(new RegistrationApiV2(socket), E164.Parse(number),
                    cancellationToken: token);
                Assert.IsFalse(session.State.Metadata.Verified);
                await session.RequestCodeAsync(VerificationTransport.Sms, cancellationToken: token);
                await session.VerifyCodeAsync(LocalSignalServer.VerificationCode, token);
                var prepared = PreparedPhoneRegistration.Generate();
                var registered = await session.RegisterAsync(prepared,
                    new(0, true, true, DiscoverableByPhoneNumber: true), skipDeviceTransfer: true, cancellationToken: token);
                var metadata = new InMemoryPreKeyRefreshStateStore();
                var stores = await prepared.CreateStoresAsync(registered, metadata);
                client = new Client(server, http, stores, prepared.Password, new DeviceId(1), options,
                    new(stores.Aci, prepared.Aci.Identity, prepared.ProfileKey, stores.Pni, prepared.Pni.Identity,
                        E164.Parse(number), Entropy: prepared.Entropy));
                await client.InitializeAsync(metadata, token);
                return client;
            }
            catch
            {
                if (client is null)
                    http.Dispose();
                else
                    await client.DisposeAsync();
                throw;
            }
        }

        internal byte[] LinkingSecrets { get; private set; } = [];

        internal async Task<Client> LinkAsync(LocalSignalServer server, CancellationToken token, bool hybrid = false)
        {
            var network = new SignalNetwork(SignalEnvironment.Production, options);
            PendingLinkedDevice link;
            PreparedDeviceLink prepared;
            if (hybrid)
            {
                using var anonymousGrpc = network.CreateGrpcClientForEndpoint(new SignalServiceEndpoint(server.Authority));
                await using var session = ProvisioningSocket.OpenPostQuantumSession(anonymousGrpc, ProvisioningType.Link, token);
                var qr = await session.GetQrCodeAsync();
                link = await Account.AddDeviceAsync(Stores, qr, LinkAccount, cancellationToken: token);
                var encrypted = link.EncryptedMessage!;
                Assert.IsTrue(Stores.IsMultiDevice);
                prepared = await PreparedDeviceLink.ReceiveAsync(session);
                LinkingSecrets = encrypted.AppendLinkingSecrets(LinkingSecrets);
                Assert.IsNotNull(prepared.LinkingSecretsBlob);
                Assert.HasCount(64, prepared.LinkingSecretsBlob);
                CollectionAssert.AreEqual(LinkingSecrets[^64..], prepared.LinkingSecretsBlob.ToByteArray());
                CollectionAssert.AreEqual(encrypted.ProvisionTimeSecret, LinkingSecrets[^64..^32]);
                CollectionAssert.AreEqual(encrypted.SecondaryUid, LinkingSecrets[^32..]);
            }
            else
            {
                await using var provisioning = await ProvisioningSocket.ConnectAsync(server.Authority, options, token);
                var qr = await provisioning.GetLinkUriAsync(linkAndSync: false, token);
                var query = QueryHelpers.ParseQuery(qr.Query);
                string publicKey = query["pub_key"].ToString();
                link = await Account.AddDeviceAsync(Stores, query["uuid"].ToString(),
                    Convert.FromBase64String(publicKey.PadRight((publicKey.Length + 3) / 4 * 4, '=')), LinkAccount,
                    cancellationToken: token);
                Assert.IsTrue(Stores.IsMultiDevice);
                prepared = await PreparedDeviceLink.ReceiveAsync(provisioning, token);
                Assert.IsNull(prepared.LinkingSecretsBlob);
            }
            var secondaryHttp = network.CreateHttpClient(new SignalServiceEndpoint(server.Authority));
            Client? client = null;
            try
            {
                var socket = new PushServiceSocket(secondaryHttp, secondaryHttp, new Dictionary<uint, HttpClient>(),
                    () => null, "local-test");
                var id = await prepared.RegisterAsync(new RegistrationApiV2(socket), "Desktop", fetchesMessages: true,
                    cancellationToken: token);
                Assert.AreEqual(id.Value, (await Account.WaitForLinkedDeviceAsync(link, cancellationToken: token)).Id);
                var metadata = new InMemoryPreKeyRefreshStateStore();
                client = new Client(server, secondaryHttp, await prepared.CreateStoresAsync(metadata),
                    prepared.Password, id, options, prepared.Account);
                await client.InitializeAsync(metadata, token);
                return client;
            }
            catch
            {
                if (client is null)
                    secondaryHttp.Dispose();
                else
                    await client.DisposeAsync();
                throw;
            }
        }

        private async Task InitializeAsync(IPreKeyRefreshStateStore metadata, CancellationToken token)
        {
            await new PreKeyRefreshService(Keys, metadata).RefreshAsync(Stores, cancellationToken: token);
            var certificate = await new CertificateApi(authenticated).GetSenderCertificateAsync(false, token);
            Certificate = SenderCertificate.Deserialize(certificate);
        }

        internal async Task<ReceivedServiceMessage.Success> ReceiveAsync(CancellationToken token) =>
            Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(await ReceiveResultAsync(token));

        internal async Task<ReceivedServiceMessage> ReceiveResultAsync(CancellationToken token)
        {
            if (deliveries is null)
            {
                await authenticated.ConnectAsync(token);
                deliveries = authenticated.ReadDeliveriesAsync(token).GetAsyncEnumerator(token);
            }
            while (await deliveries.MoveNextAsync())
            {
                if (deliveries.Current is not ChatIncomingMessage incoming)
                    continue;
                var envelope = Envelope.Parser.ParseFrom(incoming.Envelope.Span);
                var decrypted = await receiver.ReceiveAsync(envelope, incoming.Timestamp, token);
                await incoming.AcknowledgeAsync(200, token);
                // A reply on this socket confirms the server has processed the preceding acknowledgement.
                await authenticated.RequestAsync(HttpMethod.Get, "/v1/keepalive", cancellationToken: token);
                return decrypted;
            }
            throw new AssertFailedException("The WebSocket closed before the expected message arrived.");
        }

        internal async Task<byte[]> DownloadAsync(SignalServiceAttachmentPointer pointer,
            AttachmentCipherInputStream.IntegrityCheck integrity, CancellationToken token)
        {
            string path = Path.GetTempFileName();
            try
            {
                using var plaintext = await receiver.RetrieveAttachmentAsync(pointer, path, 1_000_000, integrity,
                    cancellationToken: token);
                using var output = new MemoryStream();
                await plaintext.CopyToAsync(output, token);
                return output.ToArray();
            }
            finally
            {
                File.Delete(path);
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (deliveries is not null)
                await deliveries.DisposeAsync();
            await authenticated.DisposeAsync();
            await anonymous.DisposeAsync();
            grpc.Dispose();
            http.Dispose();
        }
    }
}
