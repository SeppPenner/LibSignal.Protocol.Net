// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of lib/network/src/main/java/org/signal/network/api/ArchiveApiV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Service.Archive;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup = LibSignal.Net.Grpc.Backups;
using Errors = LibSignal.Net.Grpc.Errors;
using Socket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    internal static readonly HashSet<string> ArchiveChatMethods =
    [
        nameof(ArchiveApi.ReserveBackupIdsAsync), nameof(ArchiveApi.GetCredentialsAsync), nameof(ArchiveApi.GetRotationLimitAsync),
        nameof(ArchiveApi.ListMediaPageAsync), nameof(ArchiveApi.DownloadMessageBackupAsync)
    ];

    /// <summary>Enumerates the gRPC-backed archive methods.</summary>
    public static IEnumerable<object[]> AndroidArchiveGrpcMethods => typeof(ArchiveApi)
        .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
        .Where(method => !ArchiveChatMethods.Contains(method.Name)).Select(method => new object[] { method.Name });

    /// <summary>Checks each archive wrapper through an anonymous in-process gRPC service.</summary>
    [TestMethod]
    [DynamicData(nameof(AndroidArchiveGrpcMethods))]
    public async Task AndroidArchiveGrpcEndpoint(string endpoint)
    {
        await using var unused = new Socket(_ => throw new AssertFailedException("Expected an archive gRPC call."), true);
        var (auth, signer, server) = CreateBackupAuthentication();
        var id = ByteString.CopyFrom(new byte[15]);
        var keys = ByteString.CopyFrom(Enumerable.Range(0, 64).Select(value => (byte)value).ToArray());
        var copyItem = new CopyBackupMediaItem(2, "source", 75, id, keys);
        var deleteItem = new DeleteBackupMediaItem(3, id);
        var rejected = new Errors.FailedZkAuthentication();
        ArchiveGrpcCase test = endpoint switch
        {
            nameof(ArchiveApi.SetPublicKeyAsync) => new("SetPublicKey",
                new Backup.SetPublicKeyRequest { PublicKey = ByteString.CopyFrom(signer.Serialize()) },
                new Backup.SetPublicKeyResponse { Success = new() },
                new Backup.SetPublicKeyResponse { FailedAuthentication = rejected }, api => api.SetPublicKeyAsync(auth)),
            nameof(ArchiveApi.GetCdnCredentialsAsync) => new("GetCdnCredentials", new Backup.GetCdnCredentialsRequest { Cdn = 3 },
                new Backup.GetCdnCredentialsResponse { CdnCredentials = new() { Headers = { ["Authorization"] = "Basic archive" } } },
                new Backup.GetCdnCredentialsResponse { FailedAuthentication = rejected },
                async api => Assert.AreEqual("Basic archive", (await api.GetCdnCredentialsAsync(auth, 3))["Authorization"])),
            nameof(ArchiveApi.GetSvrbAuthorizationAsync) => new("GetSvrBCredentials", new Backup.GetSvrBCredentialsRequest(),
                new Backup.GetSvrBCredentialsResponse { SvrbCredentials = new() { Username = "archive", Password = "token" } },
                new Backup.GetSvrBCredentialsResponse { FailedAuthentication = rejected },
                async api => Assert.AreEqual("archive", (await api.GetSvrbAuthorizationAsync(auth)).Username)),
            nameof(ArchiveApi.GetMessageBackupInfoAsync) => new("GetMessageBackupInfo", new Backup.GetBackupInfoRequest(),
                new Backup.GetMessageBackupInfoResponse { BackupInfo = new() { BackupDir = "directory", Cdn = 3, BackupName = "backup" } },
                new Backup.GetMessageBackupInfoResponse { FailedAuthentication = rejected },
                async api => Assert.AreEqual(new MessageBackupInfo("directory", 3, "backup"), await api.GetMessageBackupInfoAsync(auth))),
            nameof(ArchiveApi.GetMediaBackupInfoAsync) => new("GetMediaBackupInfo", new Backup.GetBackupInfoRequest(),
                new Backup.GetMediaBackupInfoResponse { BackupInfo = new() { BackupDir = "directory", MediaDir = "media", UsedSpace = 76 } },
                new Backup.GetMediaBackupInfoResponse { FailedAuthentication = rejected },
                async api => Assert.AreEqual(new MediaBackupInfo("directory", "media", 76), await api.GetMediaBackupInfoAsync(auth))),
            nameof(ArchiveApi.GetUploadFormAsync) => new("GetUploadForm", new Backup.GetUploadFormRequest { Media = new(), UploadLength = 100 },
                new Backup.GetUploadFormResponse
                {
                    UploadForm = new() { Cdn = 3, Key = "backup", SignedUploadLocation = "https://unused.invalid/backup" }
                },
                new Backup.GetUploadFormResponse { FailedAuthentication = rejected },
                async api => Assert.AreEqual("backup", (await api.GetUploadFormAsync(auth, 100, true)).Key)),
            nameof(ArchiveApi.RefreshAsync) => new("Refresh", new Backup.RefreshRequest(),
                new Backup.RefreshResponse { Success = new() }, new Backup.RefreshResponse { FailedAuthentication = rejected },
                api => api.RefreshAsync(auth)),
            nameof(ArchiveApi.DeleteAsync) => new("DeleteAll", new Backup.DeleteAllRequest(),
                new Backup.DeleteAllResponse { Success = new() }, new Backup.DeleteAllResponse { FailedAuthentication = rejected },
                api => api.DeleteAsync(auth)),
            nameof(ArchiveApi.ListMediaAsync) => new("ListMedia", new Backup.ListMediaRequest { Cursor = "current", Limit = 2 },
                new Backup.ListMediaResponse
                {
                    ListResult = new() { BackupDir = "directory", MediaDir = "media", Cursor = "next",
                        Page = { new Backup.ListMediaResponse.Types.ListEntry { Cdn = 3, MediaId = id, Length = 75 } } }
                }, new Backup.ListMediaResponse { FailedAuthentication = rejected }, async api =>
                {
                    var page = await api.ListMediaAsync(auth, 2, "current");
                    Assert.AreEqual("next", page.Cursor);
                    Assert.AreEqual(new BackupMediaEntry(3, id, 75), page.Items.Single());
                }),
            nameof(ArchiveApi.CopyMediaAsync) => new("CopyMedia", new Backup.CopyMediaRequest { Items =
                {
                    new Backup.CopyMediaItem
                    {
                        SourceAttachmentCdn = 2, SourceKey = "source", ObjectLength = 75, MediaId = id,
                        HmacKey = ByteString.CopyFrom(keys.Span[..32]), EncryptionKey = ByteString.CopyFrom(keys.Span[32..])
                    }
                } }, new Backup.CopyMediaResponse { MediaId = id, Success = new() { Cdn = 3 } }, null, async api =>
                {
                    await using var results = api.CopyMediaAsync(auth, [copyItem]).GetAsyncEnumerator();
                    Assert.IsTrue(await results.MoveNextAsync());
                    Assert.AreEqual(new CopyBackupMediaOutcome(id, 3, null), results.Current);
                    Assert.IsFalse(await results.MoveNextAsync());
                },
                api => DrainAsync(api.CopyMediaAsync(auth, [copyItem]))),
            nameof(ArchiveApi.DeleteMediaAsync) => new("DeleteMedia",
                new Backup.DeleteMediaRequest { Items = { new Backup.DeleteMediaItem { Cdn = 3, MediaId = id } } },
                new Backup.DeleteMediaResponse { DeletedItem = new() { Cdn = 3, MediaId = id } }, null,
                async api =>
                {
                    await using var results = api.DeleteMediaAsync(auth, [deleteItem]).GetAsyncEnumerator();
                    Assert.IsTrue(await results.MoveNextAsync());
                    Assert.AreEqual(deleteItem, results.Current);
                    Assert.IsFalse(await results.MoveNextAsync());
                },
                api => DrainAsync(api.DeleteMediaAsync(auth, [deleteItem]))),
            _ => throw new AssertFailedException($"Missing archive gRPC fixture for {endpoint}.")
        };

        using (var fixture = new Reply(AnonymousBackupsPath + test.Rpc, test.Request, test.Success, VerifyRequest, expectAuthorization: false))
        await using (var local = await LoopbackGrpcService.StartAsync(fixture))
        using (var grpc = local.CreateClient(authenticated: true))
        {
            await test.Invoke(new ArchiveApi(unused, grpc, null!));
            Assert.AreEqual(1, fixture.Calls);
        }

        string? closure = test.Failure is null ? EncodeBackupStreamClosure(false) : null;
        using (var fixture = new Reply(AnonymousBackupsPath + test.Rpc, test.Request, test.Failure ?? test.Success, VerifyRequest,
            expectAuthorization: false, streamReplies: closure is null ? null : [], streamClosure: closure))
        await using (var local = await LoopbackGrpcService.StartAsync(fixture))
        using (var grpc = local.CreateClient(authenticated: true))
        {
            await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(() =>
                (test.InvokeFailedStream ?? test.Invoke)(new ArchiveApi(unused, grpc, null!)));
            Assert.AreEqual(1, fixture.Calls);
        }

        if (endpoint == nameof(ArchiveApi.GetUploadFormAsync))
        {
            var request = new Backup.GetUploadFormRequest { Messages = new(), UploadLength = 100 };
            using var fixture = new Reply(AnonymousBackupsPath + test.Rpc, request,
                new Backup.GetUploadFormResponse { ExceedsMaxUploadLength = new() }, message =>
                {
                    var form = (Backup.GetUploadFormRequest)message;
                    VerifyBackupAuthentication(form.SignedPresentation, signer, server);
                    Assert.IsNotNull(form.Messages);
                    Assert.AreEqual(100UL, form.UploadLength);
                }, expectAuthorization: false);
            await using var local = await LoopbackGrpcService.StartAsync(fixture);
            using var grpc = local.CreateClient(authenticated: true);
            await Assert.ThrowsExactlyAsync<BackupUploadTooLargeException>(() =>
                new ArchiveApi(unused, grpc, null!).GetUploadFormAsync(auth, 100, false));
        }

        void VerifyRequest(IMessage message)
        {
            var field = message.Descriptor.FindFieldByNumber(1);
            VerifyBackupAuthentication((Backup.SignedPresentation)field.Accessor.GetValue(message), signer, server);
            field.Accessor.Clear(message);
            Assert.AreEqual(test.Request, message);
        }
    }

    private static async Task DrainAsync<T>(IAsyncEnumerable<T> stream)
    {
        await foreach (T _ in stream)
        {
        }
    }

    private sealed record ArchiveGrpcCase(string Rpc, IMessage Request, IMessage Success, IMessage? Failure,
        Func<ArchiveApi, Task> Invoke, Func<ArchiveApi, Task>? InvokeFailedStream = null);
}
