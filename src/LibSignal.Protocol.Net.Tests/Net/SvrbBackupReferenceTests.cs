// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svrb.rs and rust/net/src/svrb/ppss_ops.rs (libsignal v0.110.0).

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
using LibSignal.Attest;
using LibSignal.Net;
using LibSignal.Svrb;
using LibSignal.Svrb.Proto;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup4 = LibSignal.Svrb.Backup4;
using Status = LibSignal.Svrb.Proto.Response4.Types.Status;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SvrbBackupChainTests
{
    private static readonly BackupKey ReferenceBackupKey = AccountEntropyPool.Parse(new string('a', 64)).DeriveBackupKey();

    /// <summary>Checks the original AES-CTR/HMAC round trip and rejection after changing the first ciphertext byte.</summary>
    [TestMethod]
    public void OriginalRecoveryEncryption()
    {
        byte[] cipher = Fill(2), mac = Fill(1), nonce = new byte[12], plaintext = "plaintext"u8.ToArray();
        byte[] ciphertext = SvrbBackupChain.EncryptRecoveryPayload(cipher, mac, nonce, plaintext);
        CollectionAssert.AreEqual(plaintext, SvrbBackupChain.DecryptRecoveryPayload(cipher, mac, nonce, ciphertext));
        ciphertext[0] ^= 1;
        var error = Assert.ThrowsExactly<CryptographicException>(() =>
            SvrbBackupChain.DecryptRecoveryPayload(cipher, mac, nonce, ciphertext));
        Assert.AreEqual("Invalid backup token authentication tag.", error.Message);
    }

    /// <summary>Uses the original constant server outputs and verifies the recovered token or mismatched output rejection.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalBackupRestoreKey(bool mismatch)
    {
        var clock = new FakeTimeProvider();
        var backend = new ReferenceBackend(() => Fill(1)) { RestoreOverride = () => Fill(mismatch ? (byte)2 : (byte)1) };
        byte[] initial = SvrbBackupChain.CreateNew(backend, ReferenceBackupKey);
        BackupStoreResult backup = await SvrbBackupChain.StoreAsync([backend], [], ReferenceBackupKey, initial, clock);
        Task<BackupRestoreResult> attempt = SvrbBackupChain.RestoreAsync([backend], ReferenceBackupKey, backup.Metadata, clock);
        clock.Advance(TimeSpan.FromMilliseconds(50));
        if (mismatch)
            await Assert.ThrowsExactlyAsync<CryptographicException>(() => attempt);
        else
            CollectionAssert.AreEqual(backup.ForwardSecrecyToken.ToArray(), (await attempt).ForwardSecrecyToken.ToArray());
    }

    /// <summary>Reuses the original restored salts even when the next prepare operation produces a different output.</summary>
    [TestMethod]
    public async Task OriginalStoreRestoreStore()
    {
        var firstBackend = new ReferenceBackend(() => Fill(1));
        var backup = await SvrbBackupChain.StoreAsync([firstBackend], [], ReferenceBackupKey,
            SvrbBackupChain.CreateNew(firstBackend, ReferenceBackupKey));
        var restored = await SvrbBackupChain.RestoreAsync([firstBackend], ReferenceBackupKey, backup.Metadata);
        CollectionAssert.AreEqual(backup.ForwardSecrecyToken.ToArray(), restored.ForwardSecrecyToken.ToArray());
        var nextBackend = new ReferenceBackend(() => Fill(2)) { RestoreOverride = () => Fill(1) };
        var next = await SvrbBackupChain.StoreAsync([nextBackend], [], ReferenceBackupKey, restored.NextBackupData);
        Assert.AreEqual(0, nextBackend.Finalized);
        var recovered = await SvrbBackupChain.RestoreAsync([nextBackend], ReferenceBackupKey, next.Metadata);
        var firstSalts = NextBackupPb.Parser.ParseFrom(restored.NextBackupData.Span).Restore;
        var recoveredSalts = NextBackupPb.Parser.ParseFrom(recovered.NextBackupData.Span).Restore;
        Assert.AreEqual(firstSalts.EncSalt, recoveredSalts.EncSalt);
        Assert.AreEqual(firstSalts.PwSalt, recoveredSalts.PwSalt);
        CollectionAssert.AreEqual(next.ForwardSecrecyToken.ToArray(), recovered.ForwardSecrecyToken.ToArray());
        Assert.IsFalse(restored.ForwardSecrecyToken.Span.SequenceEqual(recovered.ForwardSecrecyToken.Span));
    }

    /// <summary>Checks primary success, fallback success after 31,415 reported tries and failure of both original backends.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task OriginalPrimaryAndFallback(int outcome)
    {
        var clock = new FakeTimeProvider();
        var primary = new ReferenceBackend(() => Fill(1))
        {
            RestoreOverride = outcome == 0 ? () => Fill(1) : () => throw new SvrbException(SvrbError.RestoreFailed,
                outcome == 1 ? 31415u : 11111u),
        };
        var secondary = new ReferenceBackend(() => Fill(1))
        {
            RestoreOverride = outcome switch
            {
                0 => () => throw new AssertFailedException("A primary success contacted the fallback."),
                1 => () => Fill(1),
                _ => () => throw new SvrbException(SvrbError.RestoreFailed, 22222u),
            },
        };
        var backup = await SvrbBackupChain.StoreAsync([primary], [], ReferenceBackupKey,
            SvrbBackupChain.CreateNew(primary, ReferenceBackupKey), clock);
        Task<BackupRestoreResult> attempt = SvrbBackupChain.RestoreAsync([primary, secondary], ReferenceBackupKey, backup.Metadata, clock);
        if (outcome != 0)
        {
            clock.Advance(TimeSpan.FromMilliseconds(99));
            Assert.AreEqual(0, secondary.Restored);
            Assert.IsFalse(attempt.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(1));
        }
        if (outcome == 2)
        {
            clock.Advance(TimeSpan.FromMilliseconds(50));
            var error = await Assert.ThrowsExactlyAsync<SvrbException>(() => attempt);
            Assert.AreEqual(SvrbError.RestoreFailed, error.Error);
            Assert.AreEqual(11111u, error.TriesRemaining);
            Assert.AreEqual(2, secondary.Restored);
        }
        else
        {
            CollectionAssert.AreEqual(backup.ForwardSecrecyToken.ToArray(), (await attempt).ForwardSecrecyToken.ToArray());
            Assert.AreEqual(outcome == 0 ? 0 : 1, secondary.Restored);
        }
    }

    /// <summary>Attempts removal on both obsolete backends even when both reject the removal connection.</summary>
    [TestMethod]
    public async Task OriginalBackupDeletesBothPrevious()
    {
        var current = new ReferenceBackend(() => Fill(1));
        var previous1 = new ReferenceBackend(() => Fill(2)) { Fail = true };
        var previous2 = new ReferenceBackend(() => Fill(2)) { Fail = true };
        var clock = new FakeTimeProvider();
        Task<BackupStoreResult> storing = SvrbBackupChain.StoreAsync([current], [previous1, previous2], ReferenceBackupKey,
            SvrbBackupChain.CreateNew(current, ReferenceBackupKey), clock);
        clock.Advance(TimeSpan.FromMilliseconds(50));
        await storing;
        Assert.AreEqual(1, current.Finalized);
        Assert.AreEqual(1, previous1.Removed);
        Assert.AreEqual(1, previous2.Removed);
    }

    /// <summary>Surfaces the first of the original connection failures for each participant operation.</summary>
    [TestMethod]
    [DataRow("backup")]
    [DataRow("restore")]
    [DataRow("query")]
    [DataRow("remove")]
    public async Task OriginalParticipantConnectionErrorOrder(string operation)
    {
        var first = new IOException("All connection attempts failed.");
        var later = new AttestationException("Invalid bridge state.");
        var client = new SvrbClient([new(1, _ => Task.FromException<EnclaveConnection>(first)),
            new(2, _ => Task.FromException<EnclaveConnection>(later))]);
        Task Run() => operation switch
        {
            "backup" => client.FinalizeAsync(client.Prepare([])),
            "restore" => client.RestoreAsync(ReadOnlyMemory<byte>.Empty),
            "query" => client.QueryAsync(),
            "remove" => client.RemoveAsync(),
            _ => throw new AssertFailedException("Unexpected participant operation."),
        };
        Assert.AreSame(first, await Assert.ThrowsExactlyAsync<IOException>(Run));
    }

    /// <summary>Replays the original published-file, local-state and enclave failure sequences.</summary>
    [TestMethod]
    [DataRow("simple")]
    [DataRow("two backups")]
    [DataRow("one interrupted")]
    [DataRow("two interrupted")]
    [DataRow("metadata published only")]
    [DataRow("metadata published then interrupted")]
    [DataRow("backup after restore")]
    [DataRow("backup after restore interrupted")]
    [DataRow("second backup after restore interrupted")]
    [DataRow("restore from previous")]
    [DataRow("restore after previous removed")]
    [DataRow("either current fails")]
    [DataRow("previous fails")]
    [DataRow("restore after partial write")]
    [DataRow("all fail")]
    [DataRow("backup with both previous failing")]
    [DataRow("remove with both previous failing")]
    [DataRow("remove from reachable only")]
    [DataRow("preserve previous after restore")]
    public async Task OriginalBackupScenarios(string scenario)
    {
        var state = new ReferenceScenario();
        if (scenario == "remove from reachable only")
        {
            state.AddCurrent();
            state.AddCurrent();
            state.AddCurrent();
        }
        await state.CompleteBackup();
        switch (scenario)
        {
            case "simple":
                await state.Restore();
                await state.Restore();
                break;
            case "two backups":
                await state.CompleteBackup();
                await state.Restore();
                break;
            case "one interrupted":
                await state.Upload();
                await state.Restore();
                break;
            case "two interrupted":
                await state.Upload();
                await state.Upload();
                await state.Restore();
                break;
            case "metadata published only":
            case "metadata published then interrupted":
                state.Publish(await state.Upload());
                if (scenario == "metadata published only")
                    await state.CompleteBackup();
                else
                    await state.Upload();
                await state.Restore();
                break;
            case "backup after restore":
            case "backup after restore interrupted":
            case "second backup after restore interrupted":
                await state.Restore();
                if (scenario != "backup after restore interrupted")
                    await state.CompleteBackup();
                if (scenario != "backup after restore")
                    await state.Upload();
                await state.Restore();
                break;
            case "restore from previous":
            case "restore after previous removed":
            case "previous fails":
            case "preserve previous after restore":
                state.AddCurrent();
                state.Demote();
                if (scenario == "restore after previous removed")
                {
                    await state.CompleteBackup();
                    state.RemoveOldest();
                }
                else if (scenario == "previous fails")
                {
                    await state.Upload(1);
                    break;
                }
                await state.Restore();
                if (scenario == "preserve previous after restore")
                {
                    await state.Upload();
                    Assert.AreEqual(0, state.Backends[1].Removed);
                    Assert.IsNotNull(state.Backends[1].Stored);
                    await state.Restore();
                }
                break;
            case "either current fails":
            case "restore after partial write":
            case "all fail":
                state.AddCurrent();
                if (scenario == "all fail")
                {
                    await Assert.ThrowsExactlyAsync<IOException>(() => state.Upload(0, 1));
                    await Assert.ThrowsExactlyAsync<IOException>(() => state.Restore(0, 1));
                }
                else
                {
                    await Assert.ThrowsExactlyAsync<IOException>(() => state.Upload(0));
                    if (scenario == "either current fails")
                        await Assert.ThrowsExactlyAsync<IOException>(() => state.Upload(1));
                    else
                    {
                        await state.Restore(0);
                        await state.Restore();
                    }
                }
                break;
            case "backup with both previous failing":
            case "remove with both previous failing":
                state.AddCurrent();
                state.AddCurrent();
                state.Demote();
                state.Demote();
                if (scenario == "backup with both previous failing")
                    await state.Upload(1, 2);
                else
                    await state.Remove(1, 2);
                break;
            case "remove from reachable only":
                state.Demote();
                state.Demote();
                await Assert.ThrowsExactlyAsync<IOException>(() => state.Remove(0, 2));
                CollectionAssert.AreEqual(new[] { true, false, true, false },
                    state.Backends.Select(backend => backend.Stored is not null).ToArray());
                break;
            default:
                throw new AssertFailedException("Unexpected backup scenario.");
        }
    }

    private static byte[] Fill(byte value) => Enumerable.Repeat(value, 32).ToArray();

    private sealed class ReferenceBackend(Func<byte[]> prepare) : ISvrbBackend
    {
        internal byte[]? Stored { get; private set; }
        internal bool Fail { get; set; }
        internal int Finalized { get; private set; }
        internal int Restored { get; private set; }
        internal int Removed { get; private set; }
        internal Func<byte[]>? RestoreOverride { get; init; }

        /// <inheritdoc/>
        public Backup4 Prepare(ReadOnlySpan<byte> password) => Backup4.FromProtobuf(new LibSignal.Svrb.Proto.Backup4
        {
            Output = ByteString.CopyFrom(prepare()),
        });

        /// <inheritdoc/>
        public Task FinalizeAsync(Backup4 backup, CancellationToken cancellationToken = default)
        {
            CheckConnection(cancellationToken);
            Finalized++;
            Stored = backup.Output.ToArray();
            return Task.CompletedTask;
        }

        /// <inheritdoc/>
        public Task<byte[]> RestoreAsync(ReadOnlyMemory<byte> password, CancellationToken cancellationToken = default)
        {
            CheckConnection(cancellationToken);
            Restored++;
            byte[] data = RestoreOverride?.Invoke() ?? Stored?.ToArray()
                ?? throw new SvrbException(SvrbError.BadResponseStatus, status: Status.Missing);
            return Task.FromResult(data);
        }

        /// <inheritdoc/>
        public Task RemoveAsync(CancellationToken cancellationToken = default)
        {
            Removed++;
            CheckConnection(cancellationToken);
            Stored = null;
            return Task.CompletedTask;
        }

        private void CheckConnection(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (Fail)
                throw new IOException("All connection attempts failed.");
        }
    }

    private sealed class ReferenceScenario
    {
        private readonly FakeTimeProvider clock = new();
        private byte nextSecret;
        private int current;
        private BackupStoreResult? published;
        private ReadOnlyMemory<byte> privateState;

        internal ReferenceScenario() => AddCurrent();
        internal List<ReferenceBackend> Backends { get; } = [];

        internal void AddCurrent()
        {
            Backends.Insert(0, new ReferenceBackend(() => Fill(++nextSecret)));
            current++;
        }

        internal void Demote() => current--;
        internal void RemoveOldest() => Backends.RemoveAt(Backends.Count - 1);
        internal void Publish(BackupStoreResult backup) => published = backup;

        internal async Task CompleteBackup()
        {
            if (privateState.IsEmpty)
                privateState = SvrbBackupChain.CreateNew(Backends[0], ReferenceBackupKey);
            var backup = await Upload();
            Publish(backup);
            privateState = backup.NextBackupData;
        }

        internal Task<BackupStoreResult> Upload(params int[] failures) => Run(() =>
            SvrbBackupChain.StoreAsync(Backends.Take(current).ToArray(), Backends.Skip(current).ToArray(),
                ReferenceBackupKey, privateState, clock), failures);

        internal async Task Restore(params int[] failures)
        {
            privateState = default;
            Assert.IsNotNull(published);
            BackupRestoreResult result = await Run(() =>
                SvrbBackupChain.RestoreAsync(Backends, ReferenceBackupKey, published.Metadata, clock), failures);
            CollectionAssert.AreEqual(published.ForwardSecrecyToken.ToArray(), result.ForwardSecrecyToken.ToArray());
            privateState = result.NextBackupData;
        }

        internal Task Remove(params int[] failures) => Run(async () =>
        {
            await SvrbBackupChain.RemoveAsync(Backends.Take(current).ToArray(), Backends.Skip(current).ToArray(), clock);
            return true;
        }, failures);

        private async Task<T> Run<T>(Func<Task<T>> start, int[] failures)
        {
            foreach (int i in failures)
                Backends[i].Fail = true;
            try
            {
                Task<T> result = start();
                clock.Advance(TimeSpan.FromSeconds(1));
                return await result.WaitAsync(TimeSpan.FromSeconds(5));
            }
            finally
            {
                foreach (int i in failures)
                    Backends[i].Fail = false;
            }
        }
    }
}
