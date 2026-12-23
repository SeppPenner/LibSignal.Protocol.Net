// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svrb.rs and rust/net/src/svrb/ppss_ops.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Svrb;
using LibSignal.Svrb;
using LibSignal.Svrb.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup4 = LibSignal.Svrb.Backup4;
using Status = LibSignal.Svrb.Proto.Response4.Types.Status;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises backup chaining, failover and server coordination.</summary>
[TestClass]
public sealed class SvrbBackupChainTests
{
    private static readonly BackupKey Key = new(new byte[32]);

    /// <summary>Restores the file token and preserves an existing remote backup on the first store after restore.</summary>
    [TestMethod]
    public async Task StoreRestoreStore()
    {
        var backend = new FakeBackend();
        byte[] initial = SvrbBackupChain.CreateNew(backend, Key);
        BackupStoreResult first = await SvrbBackupChain.StoreAsync([backend], [], Key, initial);
        Assert.AreEqual(1, backend.FinalizeCalls);
        BackupRestoreResult restored = await SvrbBackupChain.RestoreAsync([backend], Key, first.Metadata);
        CollectionAssert.AreEqual(first.ForwardSecrecyToken.ToArray(), restored.ForwardSecrecyToken.ToArray());
        BackupStoreResult next = await SvrbBackupChain.StoreAsync([backend], [], Key, restored.NextBackupData);
        Assert.AreEqual(1, backend.FinalizeCalls);
        BackupRestoreResult restoredAgain = await SvrbBackupChain.RestoreAsync([backend], Key, next.Metadata);
        CollectionAssert.AreEqual(next.ForwardSecrecyToken.ToArray(), restoredAgain.ForwardSecrecyToken.ToArray());
        Assert.IsFalse(restoredAgain.ForwardSecrecyToken.Span.SequenceEqual(restored.ForwardSecrecyToken.Span));
        CollectionAssert.AreEqual(restored.NextBackupData.ToArray(), restoredAgain.NextBackupData.ToArray());
    }

    /// <summary>Recovers an existing backup file even when the subsequent upload was interrupted.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    public async Task InterruptedUpload(int count)
    {
        var backend = new FakeBackend();
        byte[] seed = SvrbBackupChain.CreateNew(backend, Key);
        BackupStoreResult last = await SvrbBackupChain.StoreAsync([backend], [], Key, seed);
        for (int i = 0; i < count; i++)
            await SvrbBackupChain.StoreAsync([backend], [], Key, last.NextBackupData);
        BackupRestoreResult restored = await SvrbBackupChain.RestoreAsync([backend], Key, last.Metadata);
        CollectionAssert.AreEqual(last.ForwardSecrecyToken.ToArray(), restored.ForwardSecrecyToken.ToArray());
    }

    /// <summary>Tries an older backend if the primary backend fails, then removes obsolete records on a successful write.</summary>
    [TestMethod]
    public async Task BackendFallback()
    {
        var plans = new Dictionary<string, byte[]>();
        var current = new FakeBackend(plans);
        var previous = new FakeBackend(plans);
        byte[] seed = SvrbBackupChain.CreateNew(previous, Key);
        BackupStoreResult first = await SvrbBackupChain.StoreAsync([previous], [], Key, seed);
        BackupRestoreResult restored = await SvrbBackupChain.RestoreAsync([current, previous], Key, first.Metadata);
        CollectionAssert.AreEqual(first.ForwardSecrecyToken.ToArray(), restored.ForwardSecrecyToken.ToArray());
        Assert.AreEqual(0, previous.RemoveCalls);
        await SvrbBackupChain.StoreAsync([current], [previous], Key, first.NextBackupData);
        Assert.AreEqual(1, previous.RemoveCalls);
        Assert.AreEqual(1, current.FinalizeCalls);
    }

    /// <summary>Refuses metadata that could make the client submit more than two restore attempts per backend.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(3)]
    public async Task MetadataPairLimit(int count)
    {
        var backend = new FakeBackend();
        var metadata = new MetadataPb { Iv = ByteString.CopyFrom(new byte[12]) };
        metadata.Pair.AddRange(Enumerable.Range(0, count).Select(_ => new MetadataPb.Types.Pair()));
        SvrbException error = await Assert.ThrowsExactlyAsync<SvrbException>(() =>
            SvrbBackupChain.RestoreAsync([backend], Key, metadata.ToByteArray()));
        Assert.AreEqual(SvrbError.InvalidMetadata, error.Error);
        Assert.AreEqual(0, backend.RestoreCalls);
    }

    /// <summary>Rejects corrupt backup metadata and retains the original upload on a current backend failure.</summary>
    [TestMethod]
    public async Task RejectCorruptionAndPartialWrite()
    {
        var backend = new FakeBackend();
        var failed = new FakeBackend { FailWrites = true };
        byte[] seed = SvrbBackupChain.CreateNew(backend, Key);
        BackupStoreResult first = await SvrbBackupChain.StoreAsync([backend], [], Key, seed);
        await Assert.ThrowsExactlyAsync<IOException>(() =>
            SvrbBackupChain.StoreAsync([backend, failed], [], Key, first.NextBackupData));
        BackupRestoreResult restored = await SvrbBackupChain.RestoreAsync([backend], Key, first.Metadata);
        CollectionAssert.AreEqual(first.ForwardSecrecyToken.ToArray(), restored.ForwardSecrecyToken.ToArray());

        MetadataPb corrupt = MetadataPb.Parser.ParseFrom(first.Metadata.Span);
        foreach (var pair in corrupt.Pair)
        {
            byte[] ct = pair.Ct.ToByteArray();
            ct[^1] ^= 0x80;
            pair.Ct = ByteString.CopyFrom(ct);
        }
        await Assert.ThrowsExactlyAsync<CryptographicException>(() =>
            SvrbBackupChain.RestoreAsync([backend], Key, corrupt.ToByteArray()));
    }

    /// <summary>Removes from reachable participants even when another participant cannot connect.</summary>
    [TestMethod]
    public async Task ParticipantConnectionFailures()
    {
        using var remote = new EnclaveClientTests.FakeTransport();
        remote.Responses = (packet, _) =>
        {
            Assert.IsNotNull(Request4.Parser.ParseFrom(packet).Remove);
            remote.Enqueue(new Response4 { Remove = new Response4.Types.Remove() });
        };
        var client = new SvrbClient([new(1, NoConnection), new(2, _ => remote.ConnectAsync())]);
        var failed = new SvrbClient([new(1, NoConnection), new(2, _ => throw new InvalidOperationException("later error"))]);
        await Assert.ThrowsExactlyAsync<IOException>(() => failed.QueryAsync());
        await Assert.ThrowsExactlyAsync<IOException>(() => failed.RestoreAsync(new byte[32]));
        await Assert.ThrowsExactlyAsync<IOException>(() => failed.FinalizeAsync(failed.Prepare([])));
        await Assert.ThrowsExactlyAsync<IOException>(() => failed.RemoveAsync());
        await client.RemoveAsync();
        Assert.AreEqual(1, remote.RequestCount);

        static Task<EnclaveConnection> NoConnection(CancellationToken _) => throw new IOException("first error");
    }

    /// <summary>Exchanges create, query, both restore rounds and removal with three attested mock servers.</summary>
    [TestMethod]
    public async Task ParticipantRoundTrip()
    {
        var servers = new SvrbTests.FakeServer?[3];
        SvrbServer[] participants = Enumerable.Range(0, servers.Length)
            .Select(i => new SvrbServer((ulong)i + 1, _ => Connect(i))).ToArray();
        var client = new SvrbClient(participants);
        byte[] password = RandomNumberGenerator.GetBytes(67);
        Backup4 backup = client.Prepare(password);
        await client.FinalizeAsync(backup);
        Assert.AreEqual(255u, await client.QueryAsync());
        CollectionAssert.AreEqual(backup.Output.ToArray(), await client.RestoreAsync(password));
        Assert.AreEqual(254u, await client.QueryAsync());
        await client.RemoveAsync();
        Assert.IsTrue(servers.All(s => s is null));

        Task<EnclaveConnection> Connect(int index)
        {
            var remote = new EnclaveClientTests.FakeTransport();
            remote.Responses = (packet, _) =>
            {
                Request4 request = Request4.Parser.ParseFrom(packet);
                switch (request.InnerCase)
                {
                    case Request4.InnerOneofCase.Create:
                        servers[index] = new SvrbTests.FakeServer(request.Create);
                        remote.Enqueue(new Response4 { Create = new Response4.Types.Create { Status = Status.Ok } });
                        break;
                    case Request4.InnerOneofCase.Query:
                        remote.Enqueue(new Response4
                        {
                            Query = new Response4.Types.Query { Status = Status.Ok, TriesRemaining = servers[index]!.Tries },
                        });
                        break;
                    case Request4.InnerOneofCase.Restore1:
                        remote.Enqueue(Response4.Parser.ParseFrom(servers[index]!.Start(packet).Span));
                        break;
                    case Request4.InnerOneofCase.Restore2:
                        remote.Enqueue(Response4.Parser.ParseFrom(servers[index]!.Complete(packet, remote.Transcript).Span));
                        break;
                    case Request4.InnerOneofCase.Remove:
                        servers[index] = null;
                        remote.Enqueue(new Response4 { Remove = new Response4.Types.Remove() });
                        break;
                    default:
                        throw new AssertFailedException("Unexpected request to the SVRB fake.");
                }
            };
            return remote.ConnectAsync();
        }
    }

    private sealed class FakeBackend(Dictionary<string, byte[]>? sharedPlans = null) : ISvrbBackend
    {
        private readonly Dictionary<string, byte[]> plans = sharedPlans ?? [];
        private byte[]? stored;
        private string? passwordHash;

        internal int FinalizeCalls { get; private set; }
        internal int RestoreCalls { get; private set; }
        internal int RemoveCalls { get; private set; }
        internal bool FailWrites { get; init; }

        /// <inheritdoc/>
        public Backup4 Prepare(ReadOnlySpan<byte> password)
        {
            Backup4 backup = Backup4.Create([1], password, 255);
            plans[Convert.ToHexString(backup.Output.Span)] = SHA256.HashData(password);
            return backup;
        }

        /// <inheritdoc/>
        public Task FinalizeAsync(Backup4 backup, CancellationToken cancellationToken = default)
        {
            if (FailWrites)
                throw new IOException("Fake backend write failed.");
            FinalizeCalls++;
            stored = backup.Output.ToArray();
            passwordHash = Convert.ToHexString(plans[Convert.ToHexString(stored)]);
            return Task.CompletedTask;
        }

        /// <inheritdoc/>
        public Task<byte[]> RestoreAsync(ReadOnlyMemory<byte> password, CancellationToken cancellationToken = default)
        {
            RestoreCalls++;
            if (stored is null)
                throw new SvrbException(SvrbError.BadResponseStatus, status: Status.Missing);
            if (passwordHash != Convert.ToHexString(SHA256.HashData(password.Span)))
                throw new SvrbException(SvrbError.RestoreFailed, 254);
            return Task.FromResult(stored.ToArray());
        }

        /// <inheritdoc/>
        public Task RemoveAsync(CancellationToken cancellationToken = default)
        {
            RemoveCalls++;
            stored = null;
            passwordHash = null;
            return Task.CompletedTask;
        }
    }
}
