// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Crypto;
using LibSignal.Service.Keys;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.MockServer;
using LibSignal.Service.Proto;
using LibSignal.Service.Registration;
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
        Assert.AreEqual(0, server.PendingDeliveries(alice.Id, alice.Device));
        Assert.AreEqual(0, server.PendingDeliveries(bob.Id, bob.Device));
    }

    private sealed class Client : IAsyncDisposable
    {
        private readonly HttpClient http;
        private readonly ServiceSocket anonymous;
        private readonly ServiceSocket authenticated;
        private readonly SignalServiceMessageReceiver receiver;
        private IAsyncEnumerator<ChatEvent>? deliveries;

        private Client(LocalSignalServer server, HttpClient http, InMemorySignalServiceDataStore stores,
            string password, DeviceId device, SignalNetworkOptions options)
        {
            this.http = http;
            Stores = stores;
            Device = device;
            var chat = new UriBuilder(server.Authority) { Scheme = "wss", Path = "/v1/websocket/" }.Uri;
            anonymous = new(token => ChatConnection.ConnectAsync(chat, new(), options, token), identified: false);
            var auth = new ChatConnectionOptions { Credentials = SignalCredentials.ForDevice(stores.Aci, device, password) };
            authenticated = new(token => ChatConnection.ConnectAsync(chat, auth, options, token), identified: true);
            Keys = new KeysApi(authenticated, anonymous);
            Sender = new SignalServiceMessageSender(stores, device, new MessageApi(authenticated, anonymous), Keys);
            receiver = new SignalServiceMessageReceiver(stores, device, [server.SenderTrustRoot]);
        }

        internal DeviceId Device { get; }
        internal InMemorySignalServiceDataStore Stores { get; }
        internal ServiceId Id => Stores.Aci.ToServiceId();
        internal KeysApi Keys { get; }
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
                client = new Client(server, http, await prepared.CreateStoresAsync(registered, metadata),
                    prepared.Password, new DeviceId(1), options);
                await new PreKeyRefreshService(client.Keys, metadata).RefreshAsync(client.Stores, cancellationToken: token);
                var certificate = await new CertificateApi(client.authenticated).GetSenderCertificateAsync(false, token);
                client.Certificate = SenderCertificate.Deserialize(certificate);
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

        internal async Task<ReceivedServiceMessage.Success> ReceiveAsync(CancellationToken token)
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
                var decrypted = Assert.IsInstanceOfType<ReceivedServiceMessage.Success>(
                    await receiver.ReceiveAsync(envelope, incoming.Timestamp, token));
                await incoming.AcknowledgeAsync(200, token);
                return decrypted;
            }
            throw new AssertFailedException("The WebSocket closed before the expected message arrived.");
        }

        public async ValueTask DisposeAsync()
        {
            if (deliveries is not null)
                await deliveries.DisposeAsync();
            await authenticated.DisposeAsync();
            await anonymous.DisposeAsync();
            http.Dispose();
        }
    }
}
