// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/storage/SignalStorageCipherTest.java,
// SignalContactRecordTest.java and api/kbs/MasterKeyTest.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Proto.Storage;
using LibSignal.Service.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using IdentifierType = LibSignal.Service.Proto.Storage.ManifestRecord.Types.Identifier.Types.Type;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises Android storage cipher, manifest and record interoperability.</summary>
[TestClass]
public sealed class SignalStorageTests
{
    private static readonly byte[] KeyBytes = Enumerable.Range(0, 32).Select(n => (byte)n).ToArray();

    /// <summary>Authenticates an encrypted record and rejects an incorrect key.</summary>
    [TestMethod]
    public void CipherRoundTrip()
    {
        byte[] data = Enumerable.Range(0, 1337).Select(n => unchecked((byte)n)).ToArray();
        byte[] encrypted = SignalStorageCipher.Encrypt(KeyBytes, data);
        CollectionAssert.AreEqual(data, SignalStorageCipher.Decrypt(KeyBytes, encrypted));
        Assert.AreEqual(data.Length + 28, encrypted.Length);
        Assert.IsFalse(encrypted.AsSpan().SequenceEqual(SignalStorageCipher.Encrypt(KeyBytes, data)));
    }

    /// <summary>Rejects a wrong key, a modified tag and a truncated ciphertext.</summary>
    [TestMethod]
    public void RejectsInvalidCiphertext()
    {
        byte[] encrypted = SignalStorageCipher.Encrypt(KeyBytes, new byte[1337]);
        byte[] wrong = (byte[])KeyBytes.Clone();
        wrong[0]++;
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => SignalStorageCipher.Decrypt(wrong, encrypted));
        encrypted[^1] ^= 1;
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => SignalStorageCipher.Decrypt(KeyBytes, encrypted));
        Assert.ThrowsExactly<CryptographicException>(() => SignalStorageCipher.Decrypt(KeyBytes, encrypted.AsSpan(0, 27)));
    }

    /// <summary>Checks the legacy and current wire derivations against independent vectors.</summary>
    [TestMethod]
    public void KeyDerivations()
    {
        var key = new StorageKey(KeyBytes);
        var ikm = new RecordIkm(ByteString.CopyFrom(KeyBytes));
        CollectionAssert.AreEqual(Convert.FromHexString("c8ecd95a2da25dca34a32b63f7c7efaf436f15a6b4c2dcc636eec4bdfff2bd1c"),
            key.DeriveManifestKey(42));
        CollectionAssert.AreEqual(Convert.FromHexString("92ec91c65b13ffe240e630a17e8b912aa77f3c9253da3875507f4c5baf287515"),
            key.DeriveItemKey([0, 1]));
        CollectionAssert.AreEqual(Convert.FromHexString("b13f3f42bb6740427c1f49ddc9aa85329c2cf2d4a445d0d391c909c50ef04504"),
            ikm.DeriveStorageItemKey([0, 1]));
    }

    /// <summary>Preserves unknown IDs and group v1 IDs through local and service serialization.</summary>
    [TestMethod]
    public void ManifestRoundTrip()
    {
        var unknown = new StorageId(81, ByteString.CopyFrom([1]));
        var groupV1 = new StorageId(IdentifierType.Groupv1, [2]);
        var account = new StorageId(IdentifierType.Account, [3]);
        var ikm = new RecordIkm(ByteString.CopyFrom(KeyBytes));
        var expected = new SignalStorageManifest(984, 7, ikm, [unknown, groupV1, account]);
        var key = new StorageKey(KeyBytes);
        var remote = expected.Encrypt(key);
        var local = SignalStorageManifest.Deserialize(expected.Serialize());
        var decrypted = SignalStorageManifest.Decrypt(remote, key);
        foreach (var manifest in new[] { local, decrypted })
        {
            Assert.AreEqual("984.7", manifest.VersionString);
            Assert.AreEqual(ikm, manifest.RecordIkm);
            Assert.AreEqual(account, manifest.AccountStorageId);
            CollectionAssert.AreEqual(expected.StorageIds.ToArray(), manifest.StorageIds.ToArray());
            Assert.IsTrue(manifest.StorageIds[0].IsUnknown);
            Assert.IsTrue(manifest.StorageIds[1].IsUnknown);
            Assert.IsFalse(manifest.StorageIds[2].IsUnknown);
        }
        Assert.AreEqual(remote.CalculateSize(), decrypted.ProtoByteSize);
        remote.Version++;
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => SignalStorageManifest.Decrypt(remote, key));
    }

    /// <summary>Authenticates every record case using either manifest key policy.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void RecordVariants(bool useRecordIkm)
    {
        var key = new StorageKey(KeyBytes);
        var ikm = useRecordIkm ? new RecordIkm(ByteString.CopyFrom(KeyBytes)) : null;
        StorageRecord[] records =
        [
            new() { Contact = new() }, new() { GroupV1 = new() }, new() { GroupV2 = new() }, new() { Account = new() },
            new() { StoryDistributionList = new() }, new() { InstalledStickerPack = new() }, new() { CallLink = new() },
            new() { ChatFolder = new() }, new() { NotificationProfile = new() }, new() { HiddenStickerPack = new() },
            new() { FavoriteSticker = new() }
        ];
        foreach (var record in records)
        {
            var id = new StorageId((int)record.RecordCase, ByteString.CopyFrom([(byte)record.RecordCase]));
            var original = new SignalStorageRecord(id, record);
            var decrypted = SignalStorageRecord.Decrypt(original.Encrypt(key, ikm), id.Type, key, ikm);
            Assert.AreEqual(original, decrypted);
            Assert.AreEqual(original, decrypted.GetTypedRecord()!.ToStorageRecord());
        }
    }

    /// <summary>Compares identity key contents rather than their backing arrays.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ContactEquality(bool different)
    {
        var mutable = new byte[32];
        var first = new ContactRecord { E164 = "+16108675309", GivenName = "a", IdentityKey = ByteString.CopyFrom(mutable) };
        mutable[0] = different ? (byte)1 : (byte)0;
        var second = first.Clone();
        second.IdentityKey = ByteString.CopyFrom(mutable);
        var left = first.ToSignalContactRecord(new StorageId(IdentifierType.Contact, [0, 0, 0, 1]));
        var right = second.ToSignalContactRecord(new StorageId(IdentifierType.Contact, [0, 0, 0, 1]));
        Assert.AreEqual(!different, left.Equals(right));
        Assert.AreEqual(!different, left.GetHashCode() == right.GetHashCode());
        Assert.AreEqual(different ? "Some fields differ: identityKey" : "All fields match.", left.DescribeDiff(right));
    }

    /// <summary>Preserves opaque fields when an older client updates a storage record.</summary>
    [TestMethod]
    public void ContactUnknownFields()
    {
        byte[] raw = [0xa0, 0x06, 0x01];
        var contact = SignalContactRecord.NewBuilder(raw);
        var id = new StorageId(IdentifierType.Contact, [1]);
        CollectionAssert.AreEqual(raw, contact.ToSignalContactRecord(id).SerializeUnknownFields());
        contact.PniBinary = ByteString.CopyFrom(Convert.FromHexString("EBEF429E695E4F51BCC4526A60AC68C7"));
        Assert.AreEqual(new Pni(Guid.Parse("ebef429e-695e-4f51-bcc4-526a60ac68c7")), contact.GetPni());
        Assert.AreEqual(new ContactRecord(), SignalContactRecord.NewBuilder([0xff]));
    }

    /// <summary>Rejects malformed master keys and compares valid master keys by value.</summary>
    [TestMethod]
    public void MasterKeyValueSemantics()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new SvrKey(new byte[31]));
        Assert.ThrowsExactly<ArgumentException>(() => new SvrKey(new byte[33]));
        Assert.ThrowsExactly<ArgumentException>(() => new SvrKey((byte[]?)null));
        var a = new SvrKey(new byte[32]);
        var b = new SvrKey(new byte[32]);
        var unequal = new byte[32];
        unequal[0] = 1;
        var c = new SvrKey(unequal);
        Assert.AreEqual(a, b);
        Assert.AreEqual(a.GetHashCode(), b.GetHashCode());
        Assert.AreNotEqual(a, c);
        Assert.AreNotEqual(a.GetHashCode(), c.GetHashCode());
    }

    /// <summary>Reads and writes encrypted service records through scoped authorization and bounded batches.</summary>
    [TestMethod]
    public async Task StorageWorkflow()
    {
        using var authorization = new LocalSignalWebSocket();
        using var remote = new LocalSignalWebSocket();
        using HttpClient client = ServiceApiTests.CreateHttpClient(remote);
        await using var chat = ServiceTransportTests.OpenChat(authorization, true);
        var api = new StorageServiceApi(chat, new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>()));
        var key = new StorageKey(KeyBytes);
        var service = new StorageService(api, key);
        var records = Enumerable.Range(0, 1001).Select(value =>
        {
            Span<byte> id = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(id, value);
            return new StorageId(IdentifierType.Contact, id);
        }).ToArray();
        var opaque = new StorageId(195, ByteString.CopyFrom([1]));
        var ikm = new RecordIkm(ByteString.CopyFrom(KeyBytes));
        var manifest = new SignalStorageManifest(8, 3, ikm, records.Append(opaque));
        var contact = new SignalContactRecord(records[0], new ContactRecord { GivenName = "contact" }).ToStorageRecord();
        var wire = manifest.Encrypt(key);
        var auth = authorization.RunAsync(async (ssl, upgrade, token) =>
        {
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
            for (int i = 0; i < 3; i++)
            {
                var request = await ServiceTransportTests.ReadRequestAsync(peer, token);
                Assert.AreEqual("/v1/storage/auth", request.Path);
                await ServiceTransportTests.ReplyAsync(peer, request, 200, """{"username":"store","password":"key"}""", token);
            }
        });
        var load = ServiceApiTests.RunHttpAsync(remote, (head, body) =>
        {
            StringAssert.StartsWith(head, "GET /v1/storage/manifest HTTP/1.1");
            StringAssert.Contains(head, "Authorization: Basic c3RvcmU6a2V5");
            Assert.IsEmpty(body);
            return (200, "", wire.ToByteArray());
        });
        var decoded = await service.GetManifestAsync(remote.Token);
        await load;
        Assert.IsNotNull(decoded);
        Assert.AreEqual(1002, decoded.StorageIds.Count);
        Assert.AreEqual(opaque, decoded.StorageIds[^1]);
        var firstBatch = ReadBatch(0, 1000, contact.Encrypt(key, ikm));
        var read = service.ReadRecordsAsync(decoded.StorageIds, decoded.RecordIkm, remote.Token);
        await firstBatch;
        await ReadBatch(1000, 1, null);
        var result = await read;
        CollectionAssert.AreEqual(new[] { contact, SignalStorageRecord.ForUnknown(opaque) }, result.ToArray());

        var write = ServiceApiTests.RunHttpAsync(remote, (head, body) =>
        {
            StringAssert.StartsWith(head, "PUT /v1/storage?sendRemoteManifestOnConflict=false HTTP/1.1");
            StringAssert.Contains(head, "Authorization: Basic c3RvcmU6a2V5");
            var request = WriteOperation.Parser.ParseFrom(body);
            var next = SignalStorageManifest.Decrypt(request.Manifest, key);
            Assert.AreEqual(9UL, next.Version);
            Assert.AreEqual(opaque, next.StorageIds[^1]);
            Assert.AreEqual(contact, SignalStorageRecord.Decrypt(request.InsertItem.Single(), contact.Id.Type, key, next.RecordIkm));
            Assert.AreEqual(records[1].Raw, request.DeleteKey.Single());
            return (200, "", []);
        });
        await service.WriteRecordsAsync(new SignalStorageManifest(9, 3, ikm, [records[0], opaque]),
            [contact], [records[1].Raw], cancellationToken: remote.Token);
        await write;
        await auth;

        Task ReadBatch(int start, int count, StorageItem? item) => ServiceApiTests.RunHttpAsync(remote, (head, body) =>
        {
            StringAssert.StartsWith(head, "PUT /v1/storage/read HTTP/1.1");
            var request = ReadOperation.Parser.ParseFrom(body);
            CollectionAssert.AreEqual(records.Skip(start).Take(count).Select(record => record.Raw).ToArray(), request.ReadKey.ToArray());
            var response = new StorageItems();
            if (item is not null)
                response.Items.Add(item);
            return (200, "", response.ToByteArray());
        });
    }
    /// <summary>Rejects authenticated storage manifests with conflicting encrypted and outer versions.</summary>
    [TestMethod]
    public void RejectsMismatchedManifestVersions()
    {
        var key = new StorageKey(new byte[32]);
        var inner = new ManifestRecord { Version = 6, SourceDevice = 1 };
        var outer = new StorageManifest
        {
            Version = 7,
            Value = ByteString.CopyFrom(SignalStorageCipher.Encrypt(key.DeriveManifestKey(7), inner.ToByteArray()))
        };
        Assert.ThrowsExactly<System.IO.InvalidDataException>(() => SignalStorageManifest.Decrypt(outer, key));
    }

}
