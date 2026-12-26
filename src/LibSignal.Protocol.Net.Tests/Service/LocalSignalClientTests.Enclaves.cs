// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Attest;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service.MockServer;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class LocalSignalClientTests
{
    /// <summary>Completes a token-acknowledged lookup on a pinned CDSI WebSocket.</summary>
    [TestMethod]
    public async Task DiscoversRegisteredContacts()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        var number = E164.Parse("+12025550102");
        var missing = E164.Parse("+12025550199");
        ReadOnlyMemory<byte> persisted = default;
        var result = await alice.Account.DiscoverContactsAsync(
            new([number, missing], [], [new(bob.Stores.Aci, bob.LinkAccount.ProfileKey.DeriveAccessKey())]),
            (value, _) =>
            {
                Assert.AreEqual(0, server.CompletedDiscoveries);
                persisted = value.ToArray();
                return Task.CompletedTask;
            }, token);
        Assert.AreEqual(32, persisted.Length);
        Assert.AreEqual(2, result.DebugPermitsUsed);
        CollectionAssert.AreEqual(new CdsiRecord[]
        {
            new(number, bob.Stores.Aci, bob.Stores.Pni),
            new(missing, null, null)
        }, result.Records.ToArray());
        var next = await alice.Account.DiscoverContactsAsync(new([], [number], [], persisted),
            (_, _) => Task.CompletedTask, token);
        Assert.AreEqual(new CdsiRecord(number, null, bob.Stores.Pni), next.Records[0]);
        Assert.AreEqual(0, next.DebugPermitsUsed);
        Assert.AreEqual(2, server.CompletedDiscoveries);

        int saves = 0;
        var invalid = await Assert.ThrowsExactlyAsync<CdsiException>(() => alice.Account.DiscoverContactsAsync(
            new([], [number], [], new byte[32]), (_, _) => { saves++; return Task.CompletedTask; }, token));
        Assert.AreEqual((ushort)4101, invalid.CloseCode);
        Assert.AreEqual(0, saves);
        Assert.AreEqual(2, server.CompletedDiscoveries);

        byte[] wrongKey = server.EnclavePublicKey;
        wrongKey[0] ^= 1;
        Assert.ThrowsExactly<AttestationException>(() => EnclaveHandshake.StartWithPinnedKey(server.EnclavePublicKey, wrongKey));
    }

    /// <summary>Persists an SVR2 backup before exposure and restores its key from the linked device.</summary>
    [TestMethod]
    public async Task BacksUpAndRestoresPin()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var linked = await alice.LinkAsync(server, token);
        var key = alice.LinkAccount.Entropy!.DeriveSvrKey();
        byte[]? persisted = null;
        const string pin = "827464";
        await alice.Account.BackupPinAsync(pin, key, (session, _) =>
        {
            Assert.IsFalse(session.IsComplete);
            Assert.IsFalse(server.HasExposedBackup(alice.Id));
            persisted = session.Serialize();
            return Task.CompletedTask;
        }, maxTries: 5, cancellationToken: token);
        Assert.IsNotNull(persisted);
        Assert.IsTrue(server.HasExposedBackup(alice.Id));
        var saved = Svr2BackupSession.Deserialize(persisted);
        await linked.Account.ResumePinBackupAsync(saved, token);
        Assert.IsTrue(saved.IsComplete);
        var rejected = await Assert.ThrowsExactlyAsync<Svr2Exception>(() => linked.Account.RestorePinAsync("119922",
            cancellationToken: token));
        Assert.AreEqual(Svr2Error.PinMismatch, rejected.Error);
        Assert.AreEqual(4u, rejected.TriesRemaining);
        var restored = await linked.Account.RestorePinAsync(pin, cancellationToken: token);
        Assert.AreEqual(key, restored.Key);
        Assert.AreEqual(4u, restored.TriesRemaining);
    }
}
