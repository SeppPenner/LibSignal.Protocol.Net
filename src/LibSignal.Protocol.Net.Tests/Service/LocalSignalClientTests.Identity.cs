// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Messages;
using LibSignal.Service.MockServer;
using LibSignal.Service.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class LocalSignalClientTests
{
    /// <summary>Publishes, decrypts, rotates and deletes a username link across two clients.</summary>
    [TestMethod]
    public async Task ResolvesUsernameLinks()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        var username = await alice.Account.ReserveExactUsernameAsync("localalice", "4242", cancellationToken: token);
        var published = await alice.Account.ConfirmUsernameAsync(username, token);
        Assert.AreEqual(1, server.UsernameCount);
        var originalLink = UsernameLinkComponents.Parse(published.ToUrl());
        Assert.IsNotNull(originalLink);
        var resolved = await bob.Account.ResolveUsernameLinkAsync(originalLink, token);
        Assert.IsNotNull(resolved);
        Assert.AreEqual("localalice.4242", resolved.Username.ToString());
        Assert.AreEqual(alice.Stores.Aci, resolved.Account);

        var replaced = await alice.Account.SetUsernameLinkAsync(username, cancellationToken: token);
        Assert.AreNotEqual(published.Handle, replaced.Handle);
        Assert.IsNull(await bob.Account.ResolveUsernameLinkAsync(originalLink, token));
        var newLink = UsernameLinkComponents.Parse(replaced.ToUrl())!;
        Assert.AreEqual(alice.Stores.Aci, (await bob.Account.ResolveUsernameLinkAsync(newLink, token))?.Account);
        await alice.Account.DeleteUsernameAsync(token);
        Assert.AreEqual(0, server.UsernameCount);
        Assert.IsNull(await bob.Account.ResolveUsernameLinkAsync(newLink, token));
    }

    /// <summary>Receives a retry receipt for a lost session and recovers the original message with fresh prekeys.</summary>
    [TestMethod]
    public async Task RecoversLostSessionWithRetryReceipt()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        await StartConversationAsync(alice, bob, timestamp, token);
        await bob.Stores.AciStore.StoreSessionAsync(alice.Id.ToProtocolAddress(alice.Device), new SessionRecord());

        const string text = "Recover this message";
        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = timestamp + 2, Body = text }, cancellationToken: token));
        var failure = Assert.IsInstanceOfType<ReceivedServiceMessage.Undecryptable>(await bob.ReceiveResultAsync(token));
        Assert.AreEqual(SignalProtocolError.InvalidMessage, failure.Error.Error);
        Assert.IsNotNull(failure.RetryReceipt);
        Assert.IsInstanceOfType<SendMessageResult.Success>(await bob.Sender.SendRetryReceiptAsync(alice.Id, timestamp + 3,
            failure.RetryReceipt, cancellationToken: token));
        var report = (await alice.ReceiveAsync(token)).DecryptionError;
        Assert.IsNotNull(report);
        Assert.AreEqual(timestamp + 2, report.Timestamp.EpochMilliseconds);
        Assert.AreEqual(alice.Device.Value, report.DeviceId);
        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.ResendForRetryAsync(bob.Id, bob.Device,
            report, timestamp + 2, new Content { DataMessage = new() { Timestamp = timestamp + 2, Body = text } },
            cancellationToken: token));
        var recovered = await bob.ReceiveAsync(token);
        Assert.AreEqual(text, recovered.Content.DataMessage.Body);
        Assert.AreEqual(CiphertextMessageType.PreKey, recovered.Metadata.EnvelopeMetadata.CiphertextMessageType);
        Assert.AreEqual(0, server.PendingDeliveries(bob.Id, bob.Device));
    }

    /// <summary>Detects a changed identity and requires the application to accept it before replacing the session.</summary>
    [TestMethod]
    public async Task DetectsSafetyNumberChangeAfterReregistration()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        const string number = "+12025550102";
        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        ServiceId bobId;
        ProtocolAddress bobAddress;
        string original;
        await using (var bob = await Client.RegisterAsync(server, number, token))
        {
            await StartConversationAsync(alice, bob, timestamp, token);
            bobId = bob.Id;
            bobAddress = bob.Id.ToProtocolAddress(bob.Device);
            var known = await alice.Stores.AciStore.GetIdentityAsync(bobAddress);
            Assert.IsNotNull(known);
            original = SafetyNumber(alice, bobId, known);
            Assert.AreEqual(original, SafetyNumber(bob, alice.Id, alice.LinkAccount.AciIdentity.IdentityKey));
        }
        await using var replacement = await Client.RegisterAsync(server, number, token);
        Assert.AreEqual(bobId, replacement.Id);
        Assert.AreEqual(2, server.AccountCount);
        var fresh = (await alice.Keys.GetPreKeyAsync(bobId, replacement.Device, token)).IdentityKey;
        Assert.AreNotEqual(original, SafetyNumber(alice, bobId, fresh));
        await alice.Stores.AciStore.ArchiveSessionAsync(bobAddress);
        var message = new SignalServiceDataMessage { Timestamp = timestamp + 2, Body = "Verified again" };
        var rejected = Assert.IsInstanceOfType<SendMessageResult.Failure>(
            await alice.Sender.SendDataAsync(bobId, message, cancellationToken: token));
        Assert.AreEqual(SendMessageResult.FailureKind.Identity, rejected.Reason);
        Assert.AreEqual(0, server.PendingDeliveries(bobId, replacement.Device));
        Assert.AreEqual(IdentityChange.ReplacedExisting, await alice.Stores.AciStore.SaveIdentityAsync(bobAddress, fresh));
        Assert.IsInstanceOfType<SendMessageResult.Success>(
            await alice.Sender.SendDataAsync(bobId, message, cancellationToken: token));
        Assert.AreEqual(message.Body, (await replacement.ReceiveAsync(token)).Content.DataMessage.Body);
    }

    private static async Task StartConversationAsync(Client alice, Client bob, ulong timestamp, CancellationToken token)
    {
        Assert.IsInstanceOfType<SendMessageResult.Success>(await alice.Sender.SendDataAsync(bob.Id,
            new() { Timestamp = timestamp, Body = "Start" }, cancellationToken: token));
        Assert.AreEqual("Start", (await bob.ReceiveAsync(token)).Content.DataMessage.Body);
        Assert.IsInstanceOfType<SendMessageResult.Success>(await bob.Sender.SendDataAsync(alice.Id,
            new() { Timestamp = timestamp + 1, Body = "Ready" }, cancellationToken: token));
        Assert.AreEqual("Ready", (await alice.ReceiveAsync(token)).Content.DataMessage.Body);
    }

    private static string SafetyNumber(Client local, ServiceId remote, IdentityKey remoteKey) =>
        Fingerprint.Create(2, 5200, local.Id.ToBinary(), local.LinkAccount.AciIdentity.IdentityKey,
            remote.ToBinary(), remoteKey).Display;
}
