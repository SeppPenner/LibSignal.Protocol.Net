// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.KeyTrans;
using LibSignal.MessageBackup;
using LibSignal.MessageBackup.Json;
using LibSignal.MessageBackup.Proto;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.KeyTrans;
using LibSignal.Service.Messages;
using LibSignal.Service.MockServer;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup = LibSignal.MessageBackup.MessageBackup;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class LocalSignalClientTests
{
    /// <summary>Checks an anonymous replayed key transparency search using the recorded verification time.</summary>
    [TestMethod]
    public async Task VerifiesRecordedKeyTransparency()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        var (response, stored, distinguished) = KeyTransparencyTests.Fixture();
        var account = KeyTransparencyAccount.FromStored(stored);
        var aci = new Aci(new Guid("90c979fd-eab4-4a08-b6da-69dedeab9b29"));
        var publicKey = PublicKey.Deserialize(Convert.FromHexString("05cdcbb178067f0ddfd258bb21d006e0aa9c7ab132d9fb5e8b027de07d947f9d0c"));
        var phone = new KeyTransparencyPhone(E164.Parse("+18005550100"),
            Convert.FromHexString("108d84b71be307bdf101e380a1d7f2a2"));
        byte[] username = Convert.FromHexString("dc711808c2cf66d5e6a33ce41f27d69d942d2e1ff4db22d39b42d2eff8d09746");
        server.AddKeyTransparencyReplay(aci, distinguished.Size, account.TreeHead.Size, response.ToByteArray());
        var chatUri = new UriBuilder(server.Authority) { Scheme = "wss", Path = "/v1/websocket/" }.Uri;
        await using var chat = await ChatConnection.ConnectAsync(chatUri, new(),
            new SignalNetworkOptions { Tls = server.Trust, UseIpv6 = false, UseDnsOverHttps = false }, token);
        var client = new ChatKeyTransparency(chat, SignalEnvironment.Staging.KeyTransparency, new RecordedTransparencyTime());
        var verified = await client.SearchAsync(aci, publicKey, distinguished, phone, username, account, token);
        Assert.IsFalse(verified.MissingPhone);
        Assert.IsFalse(verified.MissingUsernameHash);
        Assert.IsNotNull(verified.Account.Phone);
        Assert.IsNotNull(verified.Account.UsernameHash);
        Assert.AreEqual(1, server.KeyTransparencySearches);
    }

    /// <summary>Exports a received message to an authenticated container and to readable backup JSON.</summary>
    [TestMethod]
    public async Task ExportsAndValidatesMessageBackup()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        const string text = "Keep this message";
        Assert.IsInstanceOfType<SendMessageResult.Success>(
            await alice.Sender.SendDataAsync(bob.Id, new() { Timestamp = timestamp, Body = text }, cancellationToken: token));
        var received = (await bob.ReceiveAsync(token)).Content.DataMessage;
        Assert.AreEqual(text, received.Body);
        Assert.AreEqual(0, server.PendingDeliveries(bob.Id, bob.Device));

        var header = new BackupInfo
        {
            Version = 1, BackupTimeMs = timestamp + 1000, MediaRootBackupKey = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(32)),
            FirstAppVersion = "1.0", CurrentAppVersion = "1.0"
        };
        Frame[] frames =
        [
            new() { Account = new AccountData
            {
                ProfileKey = ByteString.CopyFrom(bob.LinkAccount.ProfileKey.Serialize()),
                AccountSettings = new()
                {
                    PhoneNumberSharingMode = AccountData.Types.PhoneNumberSharingMode.Nobody,
                    DefaultSentMediaQuality = AccountData.Types.SentMediaQuality.Standard,
                    AppTheme = AccountData.Types.AppTheme.System,
                    CallsUseLessDataSetting = AccountData.Types.CallsUseLessDataSetting.MobileDataOnly
                }
            } },
            new() { Recipient = new() { Id = 1, Self = new Self() } },
            new() { Recipient = new() { Id = 2, Contact = new Contact
            {
                Aci = ByteString.CopyFrom(alice.Stores.Aci.ToBinary()), Registered = new()
            } } },
            new() { Chat = new() { Id = 1, RecipientId = 2 } },
            new() { ChatItem = new()
            {
                ChatId = 1, AuthorId = 2, DateSent = received.Timestamp,
                Incoming = new() { DateReceived = timestamp + 1 },
                StandardMessage = new() { Text = new Text { Body = received.Body } }
            } }
        ];
        using var plaintext = new MemoryStream();
        BackupFrames.Write(plaintext, header, frames);
        plaintext.Position = 0;
        var key = MessageBackupKey.Derive(bob.LinkAccount.Entropy!, bob.Stores.Aci);
        byte[] encrypted = BackupContainer.Encrypt(plaintext, key);
        var validation = Backup.Validate(encrypted, key, BackupPurpose.RemoteBackup);
        Assert.IsTrue(validation.IsValid, validation.Error?.Message);
        using var recovered = BackupContainer.Open(encrypted, key);
        var exporter = new BackupJsonExporter(BackupFrames.ReadHeader(recovered).ToByteArray());
        using var delimited = new MemoryStream();
        foreach (var frame in BackupFrames.ReadFrames(recovered))
            frame.WriteDelimitedTo(delimited);
        var export = exporter.ExportFrames(delimited.ToArray());
        Assert.IsTrue(export.All(result => result.Error is null));
        StringAssert.Contains(export.Last().Line!, text);
        Assert.IsNull(exporter.Finish());
        encrypted[^1] ^= 1;
        Assert.IsFalse(Backup.Validate(encrypted, key, BackupPurpose.RemoteBackup).IsValid);
    }

    private sealed class RecordedTransparencyTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(1775843959);
    }
}
