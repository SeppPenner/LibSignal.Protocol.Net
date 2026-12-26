// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Service;
using LibSignal.Service.MockServer;
using LibSignal.Service.Proto.Storage;
using LibSignal.Service.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class LocalSignalClientTests
{
    /// <summary>Issues a profile credential and round-trips the encrypted profile and CDN avatar.</summary>
    [TestMethod]
    public async Task FetchesVersionedProfileAndAvatar()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        var key = alice.LinkAccount.ProfileKey;
        byte[] image = new byte[12_000];
        new Random(172).NextBytes(image);
        using var avatar = new MemoryStream(image);
        string? path = await alice.Account.SetProfileAsync(alice.Stores.Aci, key,
            new("Alice", "Local client", null, null, true, []), avatar, new CdnUploads(alice.Socket),
            cancellationToken: token);
        Assert.IsNotNull(path);
        Assert.AreEqual(key.GetVersion(alice.Stores.Aci).ToString(), server.GetProfileVersion(alice.Id));

        var profile = await bob.Account.GetProfileAsync(alice.Stores.Aci, key, requestCredential: true, cancellationToken: token);
        Assert.AreEqual("Alice", profile.Name);
        Assert.AreEqual("Local client", profile.About);
        Assert.IsTrue(profile.SharePhoneNumber);
        Assert.AreEqual(path, profile.Avatar);
        Assert.IsNotNull(profile.Credential);
        Assert.AreEqual(alice.Stores.Aci, profile.Credential.Aci);
        using var decrypted = await bob.Profiles.DownloadAvatarAsync(bob.Socket, path, key, 20_000, token);
        CollectionAssert.AreEqual(image, decrypted.ToArray());
    }

    /// <summary>Synchronizes an encrypted storage record across devices and rejects a conflicting write.</summary>
    [TestMethod]
    public async Task SyncsStorageAcrossDevices()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var primary = await Client.RegisterAsync(server, "+12025550101", token);
        await using var linked = await primary.LinkAsync(server, token);
        Assert.IsNull(await linked.Storage.GetManifestAsync(token));
        var id = new StorageId(ManifestRecord.Types.Identifier.Types.Type.Contact, RandomNumberGenerator.GetBytes(16));
        var ikm = new RecordIkm(ByteString.CopyFrom(RandomNumberGenerator.GetBytes(32)));
        var record = new SignalContactRecord(id, new ContactRecord { GivenName = "Local contact" }).ToStorageRecord();

        var manifest = new SignalStorageManifest(1, primary.Device.Value, ikm, [id]);
        await primary.Storage.WriteRecordsAsync(manifest, [record], cancellationToken: token);
        Assert.AreEqual(1UL, server.StorageVersion(primary.Id));
        var fetched = await linked.Storage.GetManifestIfDifferentAsync(0, token);
        Assert.IsNotNull(fetched);
        Assert.AreEqual(1UL, fetched.Version);
        Assert.AreEqual(id, fetched.StorageIds.Single());
        var read = Assert.IsInstanceOfType<SignalContactRecord>((await linked.Storage.ReadRecordsAsync(
            fetched.StorageIds, fetched.RecordIkm, token)).Single().GetTypedRecord());
        Assert.AreEqual("Local contact", read.Proto.GivenName);

        var conflict = await Assert.ThrowsExactlyAsync<ServiceStatusException>(
            () => linked.Storage.WriteRecordsAsync(manifest, [], clearAll: true, cancellationToken: token));
        Assert.AreEqual(409, conflict.StatusCode);
        Assert.AreEqual(1UL, server.StorageVersion(primary.Id));
        await linked.Storage.WriteRecordsAsync(new SignalStorageManifest(2, linked.Device.Value, ikm, []),
            [], [id.Raw], cancellationToken: token);
        Assert.AreEqual(2UL, server.StorageVersion(primary.Id));
        Assert.IsNull(await primary.Storage.GetManifestIfDifferentAsync(2, token));
        Assert.IsEmpty(await primary.Storage.ReadRecordsAsync([id], ikm, token));
    }
}
