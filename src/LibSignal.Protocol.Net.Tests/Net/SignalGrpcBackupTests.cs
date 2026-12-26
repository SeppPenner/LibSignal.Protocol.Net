// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/backups.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string AnonymousBackupsPath = "/org.signal.chat.backup.BackupsAnonymous/";
    private const ulong BackupRedemptionTime = 1771545600;

    /// <summary>Validates media page entries, optional fields and signed anonymous authorization.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task BackupMediaPageResponse(int scenario)
    {
        var (auth, signer, server) = CreateBackupAuthentication();
        var response = new Backup.ListMediaResponse();
        if (scenario <= 2)
        {
            response.ListResult = new()
            {
                BackupDir = "backups/test", MediaDir = "media", Page = { new Backup.ListMediaResponse.Types.ListEntry { Cdn = 3, Length = 42,
                    MediaId = ByteString.CopyFrom(new byte[scenario == 2 ? 14 : 15]) } },
            };
            if (scenario == 0)
                response.ListResult.Cursor = "";
        }
        else if (scenario == 3)
            response.FailedAuthentication = new();
        using var fake = new Reply(AnonymousBackupsPath + "ListMedia", new Backup.ListMediaRequest(), response, message =>
        {
            var request = (Backup.ListMediaRequest)message;
            VerifyBackupAuthentication(request.SignedPresentation, signer, server);
            Assert.AreEqual(scenario == 0, request.HasCursor);
            Assert.AreEqual(scenario == 0, request.HasLimit);
            if (scenario == 0)
            {
                Assert.AreEqual("old cursor", request.Cursor);
                Assert.AreEqual(12u, request.Limit);
            }
        }, expectAuthorization: false);
        using var client = fake.CreateClient(authenticated: true);
        if (scenario < 2)
        {
            BackupMediaPage page = await client.ListBackupMediaAsync(auth, scenario == 0 ? "old cursor" : null, scenario == 0 ? 12u : null);
            Assert.AreEqual(scenario == 0 ? "" : null, page.Cursor);
            Assert.AreEqual("backups/test", page.BackupDirectory);
            Assert.AreEqual("media", page.MediaDirectory);
            Assert.AreEqual(new BackupMediaEntry(3, response.ListResult.Page[0].MediaId, 42), page.Items.Single());
        }
        else if (scenario == 3)
            await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(() => client.ListBackupMediaAsync(auth));
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.ListBackupMediaAsync(auth));
    }

    /// <summary>Copies batches with a reused signed presentation and reports each per-object result.</summary>
    [TestMethod]
    public async Task CopyBackupMediaBatches()
    {
        var (auth, signer, server) = CreateBackupAuthentication();
        var id = ByteString.CopyFrom(new byte[15]);
        byte[] key = Enumerable.Range(0, 64).Select(value => (byte)value).ToArray();
        var item = new CopyBackupMediaItem(2, "source", 666, id, ByteString.CopyFrom(key));
        Backup.SignedPresentation? first = null;
        var sizes = new List<int>();
        using var fake = new Reply(AnonymousBackupsPath + "CopyMedia", new Backup.CopyMediaRequest(), new Backup.CopyMediaResponse(), message =>
        {
            var request = (Backup.CopyMediaRequest)message;
            if (first is null)
            {
                first = request.SignedPresentation;
                VerifyBackupAuthentication(first, signer, server);
            }
            Assert.AreEqual(first, request.SignedPresentation);
            sizes.Add(request.Items.Count);
            foreach (var sent in request.Items)
            {
                Assert.AreEqual(item.SourceCdn, sent.SourceAttachmentCdn);
                Assert.AreEqual(item.SourceKey, sent.SourceKey);
                Assert.AreEqual(item.ObjectLength, sent.ObjectLength);
                Assert.AreEqual(item.MediaId, sent.MediaId);
                CollectionAssert.AreEqual(key[..32], sent.HmacKey.ToByteArray());
                CollectionAssert.AreEqual(key[32..], sent.EncryptionKey.ToByteArray());
            }
        }, expectAuthorization: false, streamReplies:
        [
            new Backup.CopyMediaResponse { MediaId = id, Success = new() { Cdn = 3 } },
            new Backup.CopyMediaResponse { MediaId = id, SourceNotFound = new() },
            new Backup.CopyMediaResponse { MediaId = id, WrongSourceLength = new() },
            new Backup.CopyMediaResponse { MediaId = id, OutOfSpace = new() },
        ]);
        using var client = fake.CreateClient(authenticated: true);
        var results = new List<CopyBackupMediaOutcome>();
        await foreach (var result in client.CopyBackupMediaAsync(auth, Enumerable.Repeat(item, 1001)))
            results.Add(result);
        CollectionAssert.AreEqual(new[] { 1000, 1 }, sizes);
        CopyBackupMediaOutcome[] expected =
        [new(id, 3, null), new(id, null, CopyBackupMediaFailure.SourceNotFound),
            new(id, null, CopyBackupMediaFailure.WrongSourceLength), new(id, null, CopyBackupMediaFailure.OutOfSpace)];
        CollectionAssert.AreEqual(expected.Concat(expected).ToArray(), results);
    }

    /// <summary>Yields completed deletions before surfacing a stream error and sends no further batch.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    public async Task BackupDeleteStreamClosure(bool missingReason, bool firstReplyFails)
    {
        var (auth, signer, server) = CreateBackupAuthentication();
        var item = new DeleteBackupMediaItem(3, ByteString.CopyFrom(new byte[15]));
        var reply = new Backup.DeleteMediaResponse { DeletedItem = new() { Cdn = item.Cdn, MediaId = item.MediaId } };
        using var fake = new Reply(AnonymousBackupsPath + "DeleteMedia", new Backup.DeleteMediaRequest(), reply, message =>
        {
            var request = (Backup.DeleteMediaRequest)message;
            VerifyBackupAuthentication(request.SignedPresentation, signer, server);
            Assert.HasCount(1000, request.Items);
            Assert.IsTrue(request.Items.All(sent => sent.Equals(reply.DeletedItem)));
        }, expectAuthorization: false, streamClosure: EncodeBackupStreamClosure(missingReason), streamReplies: firstReplyFails ? [] : null);
        using var client = fake.CreateClient(authenticated: true);
        await using var results = client.DeleteBackupMediaAsync(auth, Enumerable.Repeat(item, 1001)).GetAsyncEnumerator();
        if (!firstReplyFails)
        {
            Assert.IsTrue(await results.MoveNextAsync());
            Assert.AreEqual(item, results.Current);
        }
        if (missingReason)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(async () => await results.MoveNextAsync());
        else
            await Assert.ThrowsExactlyAsync<BackupAuthenticationException>(async () => await results.MoveNextAsync());
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Preserves batch boundaries and service reply order and stops at a failed item.</summary>
    [TestMethod]
    [DataRow(24, false)]
    [DataRow(4024, false)]
    [DataRow(4024, true)]
    public async Task DeleteBackupMediaChunking(int count, bool fail)
    {
        var (auth, signer, server) = CreateBackupAuthentication();
        var chunks = new List<int>();
        using var fake = new Reply(AnonymousBackupsPath + "DeleteMedia", new Backup.DeleteMediaRequest(), new Backup.DeleteMediaResponse(),
            expectAuthorization: false, createReplies: message =>
            {
                var request = (Backup.DeleteMediaRequest)message;
                VerifyBackupAuthentication(request.SignedPresentation, signer, server);
                int start = chunks.Sum();
                chunks.Add(request.Items.Count);
                Assert.IsTrue(!fail || chunks.Count <= 3);
                CollectionAssert.AreEqual(Enumerable.Range(start, request.Items.Count).ToArray(),
                    request.Items.Select(item => BinaryPrimitives.ReadInt32BigEndian(item.MediaId.Span)).ToArray());
                return request.Items.Reverse().Select(item => new Backup.DeleteMediaResponse
                {
                    DeletedItem = fail && BinaryPrimitives.ReadInt32BigEndian(item.MediaId.Span) == 2120 ? null : item,
                }).ToArray();
            });
        using var client = fake.CreateClient(authenticated: true);
        IEnumerable<DeleteBackupMediaItem> items = Enumerable.Range(0, count).Select(i =>
        {
            byte[] identifier = new byte[15];
            BinaryPrimitives.WriteInt32BigEndian(identifier, i);
            return new DeleteBackupMediaItem(3, ByteString.CopyFrom(identifier));
        });
        var actual = new List<int>();
        var enumerator = client.DeleteBackupMediaAsync(auth, items).GetAsyncEnumerator();
        await using (enumerator)
        {
            async Task DrainAsync()
            {
                while (await enumerator.MoveNextAsync())
                    actual.Add(BinaryPrimitives.ReadInt32BigEndian(enumerator.Current.MediaId.Span));
            }

            if (fail)
                Assert.AreEqual("Missing deleted backup media item.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(DrainAsync)).Message);
            else
                await DrainAsync();
        }

        int[] expectedChunks = fail ? [1000, 1000, 1000] : count == 24 ? [24] : [1000, 1000, 1000, 1000, 24];
        CollectionAssert.AreEqual(expectedChunks, chunks);
        var expected = Enumerable.Range(0, count).Chunk(1000).SelectMany(chunk => chunk.Reverse());
        if (fail)
            expected = expected.TakeWhile(i => i != 2120);
        CollectionAssert.AreEqual(expected.ToArray(), actual);
        Assert.AreEqual(chunks.Count, fake.Calls);
    }

    private static (BackupAuthentication Auth, PublicKey Signer, GenericServerSecretParams Server) CreateBackupAuthentication()
    {
        var key = new BackupKey(Enumerable.Repeat((byte)0x46, 32).ToArray());
        var context = BackupAuthCredentialRequestContext.Create(key, new Aci(new Guid("00000000-0000-0000-0000-000000000001")));
        var server = GenericServerSecretParams.Generate(Enumerable.Repeat((byte)0x43, 32).ToArray(), CredentialMode.Legacy);
        var parameters = server.GetPublicParams();
        var issue = context.Request.Issue(server, BackupRedemptionTime, BackupLevel.Paid, BackupCredentialType.Media,
            Enumerable.Repeat((byte)0x44, 32).ToArray());
        var credential = context.Receive(issue, parameters, BackupRedemptionTime, BackupCredentialType.Media);
        var signer = PrivateKey.Deserialize(Enumerable.Repeat((byte)0x45, 32).ToArray());
        return (new BackupAuthentication(credential, parameters, signer), signer.GetPublicKey(), server);
    }

    private static void VerifyBackupAuthentication(Backup.SignedPresentation presentation, PublicKey signer, GenericServerSecretParams server)
    {
        Assert.IsTrue(signer.VerifySignature(presentation.Presentation.Memory, presentation.PresentationSignature.Span));
        Assert.IsTrue(BackupAuthCredentialPresentation.Deserialize(presentation.Presentation.Span).Verify(server, BackupRedemptionTime));
    }

    private static string EncodeBackupStreamClosure(bool missingReason, bool omitDetail = false)
    {
        var reason = new Any
        {
            TypeUrl = "type.googleapis.com/google.rpc.ErrorInfo",
            Value = Encode(write =>
            {
                write.WriteTag(1, WireFormat.WireType.LengthDelimited);
                write.WriteString("STREAM_CLOSED");
                write.WriteTag(2, WireFormat.WireType.LengthDelimited);
                write.WriteString("grpc.chat.signal.org");
            }),
        };
        var closure = Any.Pack(new Backup.BackupStreamClosed
        {
            FailedAuthentication = missingReason ? null : new() { Description = "bad!" },
        });
        return Encode(write =>
        {
            write.WriteTag(3, WireFormat.WireType.LengthDelimited);
            write.WriteMessage(reason);
            if (!omitDetail)
            {
                write.WriteTag(3, WireFormat.WireType.LengthDelimited);
                write.WriteMessage(closure);
            }
        }).ToBase64();

        static ByteString Encode(Action<CodedOutputStream> write)
        {
            using var buffer = new MemoryStream();
            using var stream = new CodedOutputStream(buffer, leaveOpen: true);
            write(stream);
            stream.Flush();
            return ByteString.CopyFrom(buffer.ToArray());
        }
    }
}
