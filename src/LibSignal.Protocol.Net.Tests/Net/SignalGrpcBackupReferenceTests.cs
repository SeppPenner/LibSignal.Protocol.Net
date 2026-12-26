// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/backups.rs and rust/net/chat/src/api/backups.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup = LibSignal.Net.Grpc.Backups;
using Errors = LibSignal.Net.Grpc.Errors;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string ReferenceBackupServerParameters =
        "AIRCHmMrkZXZ9ZuwKJkA0GeMOaDSdVsU26AghADhY3l5XBYwf0UCtm2tvvYsbnPgh9uIUyERm0Wg3v7pFtg+OEfsM6fwjdBFqAgfeqs1pT9nwp2Wp6oGdAfCTrGcqraXJoyAiwAh3vogu7ltucNKh25zKiOkIeIEJNrjbx2eEwkFnqLYuk/noxaOi2Zl7R5d7+vn0Me0d2AZhu0Uuk1vpTIuYf+X4UJXV/N5TYYxwOe/OQHu4zZmdaPjtPN1EHFJC5ALV+8BY9dN5ddS7iTL1uq1ksURAA9hAZzC9/aTr7J7";

    private const string ReferenceBackupCredentialBytes =
        "AACkl2kAAAAAyQAAAAAAAAACAAAAAAAAAMUH8mZNP0qDpXFbK2e3dKL04Zw1UhyJ5ab+RlRLhAYELu5/fvwOhxzvxcnNGpqppkGOWc7SSN0kEU0MMIslejR+FDPRx0BWeRTeMmr2ngFVaHUjmazUmgCAPkr0BuLjShTidN9UW8r2M6FjodEtF/8=";

    private const string ReferenceBackupSigningKey =
        "KMhdmPEusAwoT3C2LzIbmGX6z+3HMbhgbrXmUwRfGF0=";

    private const string ReferenceBackupPublicKey =
        "BWp7eOx6q6IlijMPozln1bY34JoLFZhGu3PLDnn7hO9t";

    private static readonly Backup.SignedPresentation ReferenceBackupPresentation = new()
    {
        Presentation = ByteString.FromBase64(
            "AMkAAAAAAAAAAgAAAAAAAAAApJdpAAAAAIoiVNK2DtZIRFCtQxRiSokkSiQEKrUm86QgMg+qyZZjLuJipcWuggZt6au2i4MOhslTP4qafDZUYWZnKdX7zV4MKW1+FqHVi9kns3+gGaHRCrUEqKcTBzZj/C79ZRJObwIAAAAAAAAA7vpvGr5uokinX1GRCgDr5au1ajuE2naAsAUXPXXpxTyKZo+S3m3OdyDUusIM3sIyUFwM1OeMtmHLgDcuGAqKdYAAAAAAAAAAcqkJSxGNgTB4ERB7Qcg8tp+IZnEhGxCzuvY3KqrjgwA1LniEMcZCO9kjcSL2Q5JS5yZYrv7Kkn0p3hY4vIrKBlgb0zycYLKRrUj+ndkHKJtWV/2xC42jehDUc1P2ufIEJfu4ScD+sUt9fgAV7uDsKI/ktXnhUPT7/ZxtCCp88gEU4nTfVFvK9jOhY6HRLRf/"),
        PresentationSignature = ByteString.FromBase64(
            "TUmhLTMN7LLUOphZiAF8WZekmWzYDWlDiqNm3LirWwcSotw+yUd+MOizCpwVD+Wp9dLHjqU00xUwm+KnxtiKiA=="),
    };

    /// <summary>Matches both original backup upload requests and all five response cases.</summary>
    [TestMethod]
    [DataRow(false, 0)]
    [DataRow(false, 1)]
    [DataRow(false, 2)]
    [DataRow(false, 3)]
    [DataRow(false, 4)]
    [DataRow(true, 0)]
    [DataRow(true, 1)]
    [DataRow(true, 2)]
    [DataRow(true, 3)]
    [DataRow(true, 4)]
    public async Task OriginalBackupUploadForms(bool media, int outcome)
    {
        using var random = new ReferenceBackupRandom();
        BackupAuthentication auth = ReferenceBackupAuthentication(random);
        var request = new Backup.GetUploadFormRequest { SignedPresentation = ReferenceBackupPresentation, UploadLength = 12345 };
        if (media)
            request.Media = new();
        else
            request.Messages = new();
        var response = new Backup.GetUploadFormResponse();
        if (outcome == 0)
        {
            response.UploadForm = new() { Cdn = 123, Key = "abcde", SignedUploadLocation = "http://example.org/upload" };
            response.UploadForm.Headers.Add("one", "val1");
            response.UploadForm.Headers.Add("two", "val2");
        }
        else if (outcome == 1)
            response.FailedAuthentication = new() { Description = "bad!" };
        else if (outcome == 2)
            response.ExceedsMaxUploadLength = new() { Description = "bad!" };
        using var reply = new Reply(AnonymousBackupsPath + "GetUploadForm", request, response,
            expectAuthorization: false, grpcStatus: outcome == 4 ? 13 : 0);
        using var client = reply.CreateClient(authenticated: true);
        Task<ChatUploadForm> Fetch() => client.GetBackupUploadFormAsync(auth, 12345, media);

        switch (outcome)
        {
            case 0:
                ChatUploadForm form = await Fetch();
                Assert.AreEqual(123u, form.Cdn);
                Assert.AreEqual("abcde", form.Key);
                Assert.AreEqual(new Uri("http://example.org/upload"), form.UploadLocation);
                AssertReferenceBackupHeaders(form.Headers);
                break;
            case 1:
                await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(Fetch);
                break;
            case 2:
                await Assert.ThrowsExactlyAsync<BackupUploadTooLargeException>(Fetch);
                break;
            case 3:
                Assert.AreEqual("Missing backup response.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch)).Message);
                break;
            default:
                var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(Fetch);
                Assert.AreEqual(13, error.StatusCode);
                Assert.AreEqual(ChatFailureKind.Transport, error.Kind);
                break;
        }
        Assert.AreEqual(1, reply.Calls);
    }

    /// <summary>Checks signing key registration, credentials, lifecycle and both backup info replies.</summary>
    [TestMethod]
    [DataRow("SetPublicKey", 0)]
    [DataRow("SetPublicKey", 1)]
    [DataRow("SetPublicKey", 2)]
    [DataRow("GetCdnCredentials", 0)]
    [DataRow("GetCdnCredentials", 1)]
    [DataRow("GetCdnCredentials", 2)]
    [DataRow("GetSvrBCredentials", 0)]
    [DataRow("GetSvrBCredentials", 1)]
    [DataRow("GetSvrBCredentials", 2)]
    [DataRow("Refresh", 0)]
    [DataRow("Refresh", 1)]
    [DataRow("Refresh", 2)]
    [DataRow("DeleteAll", 0)]
    [DataRow("DeleteAll", 1)]
    [DataRow("DeleteAll", 2)]
    [DataRow("GetMessageBackupInfo", 0)]
    [DataRow("GetMessageBackupInfo", 1)]
    [DataRow("GetMessageBackupInfo", 2)]
    [DataRow("GetMediaBackupInfo", 0)]
    [DataRow("GetMediaBackupInfo", 1)]
    [DataRow("GetMediaBackupInfo", 2)]
    public async Task OriginalBackupUnaryReplies(string method, int outcome)
    {
        using var random = new ReferenceBackupRandom();
        BackupAuthentication auth = ReferenceBackupAuthentication(random);
        bool success = outcome == 0;
        Errors.FailedZkAuthentication? rejection = outcome == 1 ? new() { Description = "bad!" } : null;
        (IMessage Request, IMessage Response, Func<SignalGrpcClient, Task> Invoke) responseCase = method switch
        {
            "SetPublicKey" => (new Backup.SetPublicKeyRequest
            {
                SignedPresentation = ReferenceBackupPresentation,
                PublicKey = ByteString.FromBase64(ReferenceBackupPublicKey),
            }, success ? new Backup.SetPublicKeyResponse { Success = new() } : new() { FailedAuthentication = rejection },
                client => client.SetBackupPublicKeyAsync(auth)),
            "GetCdnCredentials" => (new Backup.GetCdnCredentialsRequest { SignedPresentation = ReferenceBackupPresentation, Cdn = 15 },
                CdnResponse(), async client => AssertReferenceBackupHeaders(await client.GetBackupCdnCredentialsAsync(auth, 15))),
            "GetSvrBCredentials" => (new Backup.GetSvrBCredentialsRequest { SignedPresentation = ReferenceBackupPresentation },
                success ? new Backup.GetSvrBCredentialsResponse { SvrbCredentials = new() { Username = "user", Password = "pass" } }
                    : new() { FailedAuthentication = rejection }, async client =>
                {
                    EnclaveAuth credentials = await client.GetBackupSvrbCredentialsAsync(auth);
                    Assert.AreEqual("user", credentials.Username);
                    Assert.AreEqual("pass", credentials.Password);
                }),
            "Refresh" => (new Backup.RefreshRequest { SignedPresentation = ReferenceBackupPresentation },
                success ? new Backup.RefreshResponse { Success = new() } : new() { FailedAuthentication = rejection },
                client => client.RefreshBackupAsync(auth)),
            "DeleteAll" => (new Backup.DeleteAllRequest { SignedPresentation = ReferenceBackupPresentation },
                success ? new Backup.DeleteAllResponse { Success = new() } : new() { FailedAuthentication = rejection },
                client => client.DeleteBackupAsync(auth)),
            "GetMessageBackupInfo" => (new Backup.GetBackupInfoRequest { SignedPresentation = ReferenceBackupPresentation },
                success ? new Backup.GetMessageBackupInfoResponse
                {
                    BackupInfo = new() { BackupDir = "backup-dir", Cdn = 3, BackupName = "backup-name" },
                } : new() { FailedAuthentication = rejection }, async client => Assert.AreEqual(new MessageBackupInfo("backup-dir", 3, "backup-name"),
                    await client.GetMessageBackupInfoAsync(auth))),
            "GetMediaBackupInfo" => (new Backup.GetBackupInfoRequest { SignedPresentation = ReferenceBackupPresentation },
                success ? new Backup.GetMediaBackupInfoResponse
                {
                    BackupInfo = new() { BackupDir = "backup-dir", MediaDir = "media-dir", UsedSpace = 123456789 },
                } : new() { FailedAuthentication = rejection }, async client => Assert.AreEqual(new MediaBackupInfo("backup-dir", "media-dir", 123456789),
                    await client.GetMediaBackupInfoAsync(auth))),
            _ => throw new AssertFailedException($"Unknown backup method {method}."),
        };
        using var fake = new Reply(AnonymousBackupsPath + method, responseCase.Request, responseCase.Response,
            expectAuthorization: false);
        using var client = fake.CreateClient(authenticated: true);
        Task Invoke() => responseCase.Invoke(client);
        if (success)
            await Invoke();
        else if (rejection is not null)
            await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(Invoke);
        else
            Assert.AreEqual("Missing backup response.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(Invoke)).Message);
        Assert.AreEqual(1, fake.Calls);

        Backup.GetCdnCredentialsResponse CdnResponse()
        {
            var response = new Backup.GetCdnCredentialsResponse { FailedAuthentication = rejection };
            if (success)
            {
                response.CdnCredentials = new();
                response.CdnCredentials.Headers.Add("one", "val1");
                response.CdnCredentials.Headers.Add("two", "val2");
            }
            return response;
        }
    }

    /// <summary>Redeems the original receipt and distinguishes rejection, missing commitment and missing response.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    public async Task OriginalBackupReceiptRedemption(int outcome)
    {
        var server = ServerSecretParams.Generate(DonationFixtureBytes((byte)'s'));
        var context = ReceiptCredentialRequestContext.Create(DonationFixtureBytes((byte)'r', 16), DonationFixtureBytes((byte)'r'));
        var presentation = context.Receive(server.GetPublicParams(),
            context.Request.Issue(server, BackupRedemptionTime, 200, DonationFixtureBytes((byte)'i')))
            .Present(server.GetPublicParams(), DonationFixtureBytes((byte)'p'));
        var request = new Backup.RedeemReceiptRequest { Presentation = ByteString.CopyFrom(presentation.Serialize()) };
        var response = new Backup.RedeemReceiptResponse();
        if (outcome == 0)
            response.Success = new Empty();
        else if (outcome == 1)
            response.InvalidReceipt = new() { Description = "bad!" };
        else if (outcome == 2)
            response.AccountMissingCommitment = new() { Description = "no ID" };
        using var fake = new Reply("/org.signal.chat.backup.Backups/RedeemReceipt", request, response, expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        Task Redeem() => client.RedeemBackupReceiptAsync(presentation);
        if (outcome == 0)
            await Redeem();
        else if (outcome < 3)
            Assert.AreEqual(outcome == 2, (await Assert.ThrowsExactlyAsync<BackupReceiptException>(Redeem)).BackupIdMissing);
        else
            Assert.AreEqual("Missing backup receipt response.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(Redeem)).Message);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Handles the original page bounds, cursor presence and invalid response cases.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    public async Task OriginalBackupMediaPages(int outcome)
    {
        using var random = new ReferenceBackupRandom();
        BackupAuthentication auth = ReferenceBackupAuthentication(random);
        var request = new Backup.ListMediaRequest { SignedPresentation = ReferenceBackupPresentation };
        if (outcome != 1)
            request.Limit = 500;
        if (outcome == 2)
            request.Cursor = "abcd1234";
        var response = new Backup.ListMediaResponse();
        int first = outcome == 2 ? 8 : 1;
        if (outcome <= 3)
        {
            response.ListResult = new() { BackupDir = "/backups", MediaDir = "/backup-media" };
            if (outcome != 2)
                response.ListResult.Cursor = "abcd1234";
            foreach (int i in Enumerable.Range(first, outcome == 3 ? 3 : 2))
                response.ListResult.Page.Add(new Backup.ListMediaResponse.Types.ListEntry
                {
                    Cdn = 8, MediaId = BackupBytes((byte)i, outcome == 3 && i == 2 ? 14 : 15), Length = (ulong)i * 1000,
                });
        }
        else if (outcome == 4)
            response.FailedAuthentication = new() { Description = "bad!" };
        using var fake = new Reply(AnonymousBackupsPath + "ListMedia", request, response, expectAuthorization: false);
        using var client = fake.CreateClient(authenticated: true);
        Task<BackupMediaPage> ReadPage() => client.ListBackupMediaAsync(auth, request.HasCursor ? request.Cursor : null,
            request.HasLimit ? request.Limit : null);
        if (outcome < 3)
        {
            BackupMediaPage page = await ReadPage();
            Assert.AreEqual("/backups", page.BackupDirectory);
            Assert.AreEqual("/backup-media", page.MediaDirectory);
            Assert.AreEqual(outcome == 2 ? null : "abcd1234", page.Cursor);
            CollectionAssert.AreEqual(new[]
            {
                new BackupMediaEntry(8, BackupBytes((byte)first, 15), (ulong)first * 1000),
                new BackupMediaEntry(8, BackupBytes((byte)(first + 1), 15), (ulong)(first + 1) * 1000),
            }, page.Items.ToArray());
        }
        else if (outcome == 3)
            Assert.AreEqual("Invalid backup media ID length (14 bytes).",
                (await Assert.ThrowsExactlyAsync<InvalidDataException>(ReadPage)).Message);
        else if (outcome == 4)
            await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(ReadPage);
        else
            Assert.AreEqual("Missing backup response.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(ReadPage)).Message);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks zero or more copy outcomes, malformed IDs and both backup stream closure responses.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task OriginalCopyBackupMedia(int outcome)
    {
        using var random = new ReferenceBackupRandom();
        BackupAuthentication auth = ReferenceBackupAuthentication(random);
        var request = new Backup.CopyMediaRequest
        {
            SignedPresentation = ReferenceBackupPresentation,
            Items = { CopyFixture(1, "key1", 111, BackupBytes(1, 15), (byte)'A', (byte)'B'),
                CopyFixture(2, "key2", 222, BackupBytes(2, 15), (byte)'C', (byte)'D') },
        };
        Backup.CopyMediaResponse[] response = outcome switch
        {
            1 => [new() { MediaId = BackupBytes(1, 15), Success = new() { Cdn = 5 } },
                new() { MediaId = BackupBytes(2, 15), SourceNotFound = new() },
                new() { MediaId = BackupBytes(3, 15), WrongSourceLength = new() },
                new() { MediaId = BackupBytes(4, 15), OutOfSpace = new() }],
            2 => [new() { MediaId = BackupBytes(1, 15), Success = new() { Cdn = 5 } },
                new() { MediaId = BackupBytes(2, 1), Success = new() { Cdn = 5 } },
                new() { MediaId = BackupBytes(3, 15), Success = new() { Cdn = 5 } }],
            _ => [],
        };
        using var fake = new Reply(AnonymousBackupsPath + "CopyMedia", request, new Backup.CopyMediaResponse(),
            expectAuthorization: false, streamReplies: response,
            streamClosure: outcome >= 3 ? EncodeBackupStreamClosure(outcome == 4, omitDetail: outcome == 4) : null);
        using var client = fake.CreateClient(authenticated: true);
        CopyBackupMediaOutcome[] actual = await ReadReferenceBackupStream(client.CopyBackupMediaAsync(auth, request.Items.Select(ToCopyItem)),
            outcome);
        CopyBackupMediaOutcome[] expected = outcome switch
        {
            1 => [new(BackupBytes(1, 15), 5, null), new(BackupBytes(2, 15), null, CopyBackupMediaFailure.SourceNotFound),
                new(BackupBytes(3, 15), null, CopyBackupMediaFailure.WrongSourceLength),
                new(BackupBytes(4, 15), null, CopyBackupMediaFailure.OutOfSpace)],
            2 => [new(BackupBytes(1, 15), 5, null)],
            _ => [],
        };
        CollectionAssert.AreEqual(expected, actual);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks the full delete stream matrix with the original media IDs and CDN values.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task OriginalDeleteBackupMedia(int outcome)
    {
        using var random = new ReferenceBackupRandom();
        BackupAuthentication auth = ReferenceBackupAuthentication(random);
        var request = new Backup.DeleteMediaRequest
        {
            SignedPresentation = ReferenceBackupPresentation,
            Items = { new Backup.DeleteMediaItem { Cdn = 1, MediaId = BackupBytes(1, 15) },
                new Backup.DeleteMediaItem { Cdn = 2, MediaId = BackupBytes(2, 15) } },
        };
        Backup.DeleteMediaResponse[] response = outcome switch
        {
            1 => [new() { DeletedItem = request.Items[0] }, new() { DeletedItem = request.Items[1] }],
            2 => [new() { DeletedItem = request.Items[0] },
                new() { DeletedItem = new() { Cdn = 2, MediaId = BackupBytes(2, 1) } },
                new() { DeletedItem = new() { Cdn = 3, MediaId = BackupBytes(3, 15) } }],
            _ => [],
        };
        using var fake = new Reply(AnonymousBackupsPath + "DeleteMedia", request, new Backup.DeleteMediaResponse(),
            expectAuthorization: false, streamReplies: response,
            streamClosure: outcome >= 3 ? EncodeBackupStreamClosure(outcome == 4, omitDetail: outcome == 4) : null);
        using var client = fake.CreateClient(authenticated: true);
        var items = request.Items.Select(item => new DeleteBackupMediaItem(item.Cdn, item.MediaId)).ToArray();
        var actual = await ReadReferenceBackupStream(client.DeleteBackupMediaAsync(auth, items), outcome);
        CollectionAssert.AreEqual(items.Take(outcome == 1 ? 2 : outcome == 2 ? 1 : 0).ToArray(), actual);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks the original 2,020 copies or deletes and stops immediately on the second request's authentication failure.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task OriginalBackupMediaChunks(bool copy, bool secondFails)
    {
        using var random = new ReferenceBackupRandom();
        BackupAuthentication auth = ReferenceBackupAuthentication(random);
        ByteString[] ids = Enumerable.Range(0, 2020).Select(i =>
        {
            byte[] id = new byte[15];
            BinaryPrimitives.WriteInt32LittleEndian(id, i);
            return ByteString.CopyFrom(id);
        }).ToArray();
        var sizes = new List<int>();
        string? closure = secondFails ? EncodeBackupStreamClosure(false) : null;
        using var fake = copy
            ? new Reply(AnonymousBackupsPath + "CopyMedia", new Backup.CopyMediaRequest(), new Backup.CopyMediaResponse(),
                expectAuthorization: false, streamClosure: closure, closureAtCall: 2, createReplies: ReplyToCopy)
            : new Reply(AnonymousBackupsPath + "DeleteMedia", new Backup.DeleteMediaRequest(), new Backup.DeleteMediaResponse(),
                expectAuthorization: false, streamClosure: closure, closureAtCall: 2, createReplies: ReplyToDelete);
        using var client = fake.CreateClient(authenticated: true);
        ByteString[] actual;
        if (copy)
        {
            var items = ids.Select(id => new CopyBackupMediaItem(2, "key", 5, id, BackupBytes(0, 64)));
            var copied = await ReadReferenceBackupStream(client.CopyBackupMediaAsync(auth, items), secondFails ? 3 : 0);
            Assert.IsTrue(copied.All(item => item.Cdn == 3 && item.Failure is null));
            actual = copied.Select(item => item.MediaId).ToArray();
        }
        else
        {
            var items = ids.Select(id => new DeleteBackupMediaItem(3, id));
            var deleted = await ReadReferenceBackupStream(client.DeleteBackupMediaAsync(auth, items), secondFails ? 3 : 0);
            Assert.IsTrue(deleted.All(item => item.Cdn == 3));
            actual = deleted.Select(item => item.MediaId).ToArray();
        }
        CollectionAssert.AreEqual(secondFails ? ids[..1000] : ids, actual);
        CollectionAssert.AreEqual(secondFails ? new[] { 1000, 1000 } : new[] { 1000, 1000, 20 }, sizes);
        Assert.AreEqual(secondFails ? 2 : 3, fake.Calls);

        IReadOnlyList<IMessage> ReplyToCopy(IMessage message)
        {
            var request = (Backup.CopyMediaRequest)message;
            Assert.AreEqual(ReferenceBackupPresentation, request.SignedPresentation);
            var expected = ids.Skip(sizes.Sum()).Take(1000).Select(id => CopyFixture(2, "key", 5, id, 0, 0)).ToArray();
            CollectionAssert.AreEqual(expected, request.Items.ToArray());
            sizes.Add(request.Items.Count);
            return secondFails && sizes.Count == 2 ? [] : request.Items.Select(item => new Backup.CopyMediaResponse
            {
                MediaId = item.MediaId, Success = new() { Cdn = 3 },
            }).ToArray();
        }

        IReadOnlyList<IMessage> ReplyToDelete(IMessage message)
        {
            var request = (Backup.DeleteMediaRequest)message;
            Assert.AreEqual(ReferenceBackupPresentation, request.SignedPresentation);
            var expected = ids.Skip(sizes.Sum()).Take(1000).Select(id => new Backup.DeleteMediaItem { Cdn = 3, MediaId = id }).ToArray();
            CollectionAssert.AreEqual(expected, request.Items.ToArray());
            sizes.Add(request.Items.Count);
            return secondFails && sizes.Count == 2 ? [] : request.Items.Select(item => new Backup.DeleteMediaResponse
            {
                DeletedItem = item,
            }).ToArray();
        }
    }

    private static async Task<T[]> ReadReferenceBackupStream<T>(IAsyncEnumerable<T> stream, int outcome)
    {
        var results = new List<T>();
        async Task Drain()
        {
            await foreach (T item in stream)
                results.Add(item);
        }

        if (outcome == 3)
            await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(Drain);
        else if (outcome is 2 or 4)
            Assert.AreEqual(outcome == 2 ? "Invalid backup media ID length (1 bytes)." : "Missing backup stream closure reason.",
                (await Assert.ThrowsExactlyAsync<InvalidDataException>(Drain)).Message);
        else
            await Drain();

        return results.ToArray();
    }

    private static ByteString BackupBytes(byte value, int length) =>
        ByteString.CopyFrom(Enumerable.Repeat(value, length).ToArray());

    private static Backup.CopyMediaItem CopyFixture(uint cdn, string key, ulong length, ByteString id, byte hmac, byte aes) =>
        new()
        {
            SourceAttachmentCdn = cdn, SourceKey = key, ObjectLength = length, MediaId = id,
            HmacKey = BackupBytes(hmac, 32), EncryptionKey = BackupBytes(aes, 32),
        };

    private static CopyBackupMediaItem ToCopyItem(Backup.CopyMediaItem item) =>
        new(item.SourceAttachmentCdn, item.SourceKey, item.ObjectLength, item.MediaId,
            ByteString.CopyFrom(item.HmacKey.Concat(item.EncryptionKey).ToArray()));

    internal static Backup.SignedPresentation BackupPresentationForWebSocket() => ReferenceBackupPresentation.Clone();

    /// <summary>Recreates the original deterministic backup credential and signed presentation.</summary>
    [TestMethod]
    public void OriginalBackupPresentationAndSignature()
    {
        // These are the individual values drawn by the upstream fixture from its seeded RNG.
        var server = GenericServerSecretParams.Generate(Convert.FromHexString(
            "b2d6a87ec06934ff5857e678d073000de42ffadfa3f464f8e92bbcc7bc8d22ee"), CredentialMode.Legacy);
        var parameters = server.GetPublicParams();
        var entropy = AccountEntropyPool.Parse("k2eb813xuidtxtou46cwjgjyzf62aukw4gl4qc88uhmjh0nxps5vpcjmoq2soa5e");
        var aci = new Aci(new Guid("cf6ce5bf-4224-4650-b587-a172ed1ce552"));
        var context = BackupAuthCredentialRequestContext.Create(entropy.DeriveBackupKey(), aci);
        var issued = context.Request.Issue(server, BackupRedemptionTime, BackupLevel.Paid, BackupCredentialType.Media,
            Convert.FromHexString("b420ae6b7631610e810f737914e6997b686558fd71089ddd463b4e54838f0b39"));
        var credential = context.Receive(issued, parameters, BackupRedemptionTime, BackupCredentialType.Media);
        var signingKey = PrivateKey.Deserialize(Convert.FromHexString(
            "2ec85d98f12eb00c284f70b62f321b9865facfedc731b8606eb5e653045f18dd"));
        CollectionAssert.AreEqual(Convert.FromBase64String(ReferenceBackupSigningKey),
            signingKey.Serialize());
        Assert.AreEqual(ByteString.FromBase64(ReferenceBackupPublicKey),
            ByteString.CopyFrom(signingKey.GetPublicKey().Serialize()));
        CollectionAssert.AreEqual(Convert.FromBase64String(
            ReferenceBackupServerParameters),
            parameters.Serialize());
        CollectionAssert.AreEqual(Convert.FromBase64String(
            ReferenceBackupCredentialBytes),
            credential.Serialize());
        using var random = new ReferenceBackupRandom();
        var auth = new BackupAuthentication(credential, parameters, signingKey, random);
        Assert.AreEqual(ReferenceBackupPresentation, auth.Present());
    }

    private static void AssertReferenceBackupHeaders(IReadOnlyDictionary<string, string> headers)
    {
        Assert.HasCount(2, headers);
        Assert.AreEqual("val1", headers["one"]);
        Assert.AreEqual("val2", headers["two"]);
    }

    private static BackupAuthentication ReferenceBackupAuthentication(ReferenceBackupRandom random)
    {
        var server = GenericServerPublicParams.Deserialize(Convert.FromBase64String(
            ReferenceBackupServerParameters));
        var credential = BackupAuthCredential.Deserialize(Convert.FromBase64String(
            ReferenceBackupCredentialBytes));
        var signer = PrivateKey.Deserialize(Convert.FromBase64String(ReferenceBackupSigningKey));
        return new BackupAuthentication(credential, server, signer, random);
    }

    private sealed class ReferenceBackupRandom : RandomNumberGenerator
    {
        // Rand samples each array element from a separate u32. The signature then fills a contiguous 64-byte buffer.
        private static readonly byte[] Bytes = Convert.FromHexString(
            "b2d6a87ec06934ff5857e678d073000de42ffadfa3f464f8e92bbcc7bc8d22eee" +
            "3302d928ad0cd0e2d23696a8bce0c53b7eda63b5167480a0003941935b909ee" +
            "6dff97d6447ea48052db6f5fcd7668cee86b48ed21b4e5d03a01f7aba7a9dcd9");
        private int offset;

        /// <inheritdoc/>
        public override void GetBytes(byte[] data) => GetBytes(data.AsSpan());

        /// <inheritdoc/>
        public override void GetBytes(Span<byte> data)
        {
            Bytes.AsSpan(offset, data.Length).CopyTo(data);
            offset += data.Length;
        }
    }
}
