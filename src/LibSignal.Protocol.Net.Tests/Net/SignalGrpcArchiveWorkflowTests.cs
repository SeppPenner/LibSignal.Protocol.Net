// SPDX-License-Identifier: AGPL-3.0-only
// Exercises lib/network/src/main/java/org/signal/network/service/ArchiveService.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Service;
using LibSignal.Service.Archive;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup = LibSignal.Net.Grpc.Backups;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Persists successful message initialization when the media public-key request fails.</summary>
    [TestMethod]
    public async Task ArchiveInitializationRetriesOnlyUninitializedSide()
    {
        using var peer = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(peer, true);
        var store = new NetworkServiceWorkflowTests.ArchiveCache { IsLinkedDevice = false };
        const ulong redemption = 1_750_032_000;
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds((long)redemption + 25));
        var issuer = GenericServerSecretParams.Generate(new byte[32]);
        string Issued(LibSignal.AccountKeys.BackupKey key, BackupCredentialType type) => Convert.ToBase64String(
            BackupAuthCredentialRequestContext.Create(key, store.Account).Request.Issue(issuer, redemption,
                BackupLevel.Paid, type, new byte[32]).Serialize());

        string messageCredential = Issued(store.MessageKey, BackupCredentialType.Messages);
        string mediaCredential = Issued(store.MediaKey, BackupCredentialType.Media);
        string reply = $$$"""{"credentials":{"messages":[{"credential":"{{{messageCredential}}}","redemptionTime":{{{redemption}}}}],"media":[{"credential":"{{{mediaCredential}}}","redemptionTime":{{{redemption}}}}]}}""";
        Task websocket = peer.RunAsync(async (ssl, upgrade, token) =>
        {
            using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (int attempt = 0; attempt < 2; attempt++)
            {
                var reserve = await ServiceTransportTests.ReadRequestAsync(socket, token);
                Assert.AreEqual("PUT", reserve.Verb);
                Assert.AreEqual("/v1/archives/backupid", reserve.Path);
                var body = JsonNode.Parse(reserve.Body.Span)!;
                Assert.AreEqual(attempt == 0, body["messagesBackupAuthCredentialRequest"] is not null);
                Assert.IsNotNull(body["mediaBackupAuthCredentialRequest"]);
                await ServiceTransportTests.ReplyAsync(socket, reserve, 204, null, token);

                var fetch = await ServiceTransportTests.ReadRequestAsync(socket, token);
                Assert.AreEqual("GET", fetch.Verb);
                StringAssert.StartsWith(fetch.Path, "/v1/archives/auth?");
                await ServiceTransportTests.ReplyAsync(socket, fetch, 200, reply, token);
            }
        });
        int registrations = 0;
        using var fake = new Reply("/org.signal.chat.backup.BackupsAnonymous/SetPublicKey", new Backup.SetPublicKeyRequest(),
            new Backup.SetPublicKeyResponse(), expectAuthorization: false, createReplies: request =>
            {
                var incoming = (Backup.SetPublicKeyRequest)request;
                Assert.IsFalse(incoming.SignedPresentation.PresentationSignature.IsEmpty);
                return ++registrations == 2 ? [new Backup.SetPublicKeyResponse { FailedAuthentication = new() }] :
                    [new Backup.SetPublicKeyResponse { Success = new() }];
            });
        using var grpc = fake.CreateClient();
        var service = new ArchiveService(new ArchiveApi(chat, grpc, null!), store, issuer.GetPublicParams(), clock);

        await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(() => service.GetArchiveServiceAccessAsync(peer.Token));
        Assert.IsTrue(store.State.Messages.Initialized);
        Assert.IsFalse(store.State.Media.Initialized);
        Assert.IsEmpty(store.State.Media.Credentials);

        var access = await service.GetArchiveServiceAccessAsync(peer.Token);
        Assert.IsTrue(store.State.Messages.Initialized);
        Assert.IsTrue(store.State.Media.Initialized);
        Assert.AreEqual(redemption, access.Messages.Credential.RedemptionTime);
        Assert.AreEqual(3, registrations);
        await websocket;
    }
}
