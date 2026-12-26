// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svrb.rs and rust/net/src/svrb/ppss_ops.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Attest;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Svrb;
using LibSignal.Service.MockServer;
using LibSignal.Svrb;
using LibSignal.Svrb.Proto;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup4 = LibSignal.Svrb.Backup4;
using Status = LibSignal.Svrb.Proto.Response4.Types.Status;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises backup chaining, failover and server coordination.</summary>
[TestClass]
public sealed partial class SvrbBackupChainTests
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

    /// <summary>Reports a failed write while a second backend is still pending and preserves previous data.</summary>
    [TestMethod]
    public async Task FinalizeReportsFirstCompletedFailure()
    {
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var canceled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var failure = new IOException("Backend refused finalization.");
        var slow = new FakeBackend
        {
            Finalization = async token =>
            {
                using var registration = token.Register(() => canceled.TrySetResult());
                await release.Task;
            },
        };
        var failed = new FakeBackend { Finalization = _ => Task.FromException(failure) };
        var previous = new FakeBackend();
        byte[] initial = SvrbBackupChain.CreateNew(slow, Key);
        Task<BackupStoreResult> store = SvrbBackupChain.StoreAsync([slow, failed], [previous], Key, initial);
        try
        {
            Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<IOException>(() => store.WaitAsync(TimeSpan.FromSeconds(5))));
            await canceled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.AreEqual(0, previous.RemoveCalls);
        }
        finally
        {
            release.TrySetResult();
        }
    }

    /// <summary>Refuses metadata that could make the client submit more than two restore attempts per backend.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task MetadataPairLimit(int count)
    {
        var backend = new FakeBackend();
        var metadata = new MetadataPb { Iv = ByteString.CopyFrom(new byte[12]) };
        metadata.Pair.AddRange(Enumerable.Range(0, count).Select(_ => new MetadataPb.Types.Pair()));
        SvrbException error = await Assert.ThrowsExactlyAsync<SvrbException>(() =>
            SvrbBackupChain.RestoreAsync([backend], Key, metadata.ToByteArray()));
        Assert.AreEqual(SvrbError.InvalidMetadata, error.Error);
        StringAssert.Contains(error.Message, count == 0 ? "No recovery pairs." : "Too many recovery pairs.");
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
            .Select(i => new SvrbServer((ulong)i + 1, _ => Connect(() => servers[i], state => servers[i] = state))).ToArray();
        var client = new SvrbClient(participants);
        byte[] password = RandomNumberGenerator.GetBytes(67);
        Backup4 backup = client.Prepare(password);
        await client.FinalizeAsync(backup);
        Assert.AreEqual(255u, await client.QueryAsync());
        CollectionAssert.AreEqual(backup.Output.ToArray(), await client.RestoreAsync(password));
        Assert.AreEqual(254u, await client.QueryAsync());
        await client.RemoveAsync();
        Assert.IsTrue(servers.All(s => s is null));
    }

    /// <summary>Replicates an official one-participant plan to both loopback backends and restores from each.</summary>
    [TestMethod]
    public async Task StandardEnvironmentBackends()
    {
        var credentials = new EnclaveAuth("backup", "token");
        var network = new SignalNetwork(SignalEnvironment.Production);
        Assert.HasCount(2, network.CreateSvrbClient(credentials));
        Assert.HasCount(1, new SignalNetwork(SignalEnvironment.Staging).CreateSvrbClient(credentials));
        // Output of the v0.110.0 native createNewBackupChain with a backup key of 32 bytes of 0x2a.
        byte[] official = Convert.FromBase64String(
            "Ct0BCiDLzRRkSYOO4mBgqbampohFnhX0u13WKyLC/ZwiDrYNNxK4AQqTAQqQAQj/ARIg+7vb9KOzMXRCJDfH/Dq/FrLp/GXRlhey6v/fcZYc0QUaIDhkLWUXhzKvTXkKluzwgwnfqU029LmTesdIs9jdvg0pIiBUQ5sJcoq1sdRDow0EhH/6mW0RL6q3GbKeRGL8OTwjhSogAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1cCERyBIg8f/bU1L+tMxB4cqWb+pUCCKkQhtL6UqkWnx/WHxbk9Y=");
        NextBackupPb plan = NextBackupPb.Parser.ParseFrom(official);
        var key = new BackupKey(Enumerable.Repeat((byte)42, 32).ToArray());
        using var q3 = new LocalSignalWebSocket();
        using var q2 = new LocalSignalWebSocket();
        var q3Responder = new LocalEnclaveResponder();
        var q2Responder = new LocalEnclaveResponder();
        Task q3Server = Serve(q3, q3Responder, "/v1/fdbbacdc0c043d0d53fe1440f62728de0386f45ab0a275bd8f99e03a02af355e");
        Task q2Server = Serve(q2, q2Responder, "/v1/2048e20fcd07d0992c4907e8e04c5a85f1f993d195004c7342675343ca2e524b");
        var backends = network.CreateSvrbBackends((measurement, config, token) =>
        {
            var (remote, responder) = config.GroupId switch
            {
                14899358270260239030 => (q3, q3Responder),
                15457520608692442134 => (q2, q2Responder),
                _ => throw new AssertFailedException("Unexpected SVRB Raft group."),
            };
            return SignalNetwork.ConnectEnclaveAsync(new Uri(remote.Uri, EnclaveEndpoint.SgxPath(measurement)), [],
                credentials, new SignalNetworkOptions { Tls = remote.Trust },
                evidence => EnclaveHandshake.StartWithPinnedKey(evidence.Span, responder.PublicKey), token);
        });

        var stored = await SvrbBackupChain.StoreAsync(backends, [], key, official);
        Assert.AreEqual(1, NextBackupPb.Parser.ParseFrom(stored.NextBackupData.Span).Backup.Backup4.Requests.Count);
        byte[] password = key.DeriveForwardSecrecyPassword(plan.Backup.PwSalt.Span);
        foreach (var backend in backends)
            CollectionAssert.AreEqual(plan.Backup.Backup4.Output.ToByteArray(), await backend.RestoreAsync(password));
        await Task.WhenAll(q3Server, q2Server);

        async Task Serve(LocalSignalWebSocket remote, LocalEnclaveResponder responder, string path)
        {
            SvrbTests.FakeServer? state = null;
            await Exchange(async (receive, send, _) =>
            {
                byte[] packet = await receive();
                CollectionAssert.AreEqual(plan.Backup.Backup4.Requests[0].ToByteArray(), packet);
                state = new SvrbTests.FakeServer(Request4.Parser.ParseFrom(packet).Create);
                await send(new Response4 { Create = new Response4.Types.Create { Status = Status.Ok } }.ToByteArray());
            });
            await Exchange(async (receive, send, connection) =>
            {
                await send(state!.Start(await receive()));
                await send(state.Complete(await receive(), connection.GetHandshakeHash()));
            });

            Task Exchange(Func<Func<Task<byte[]>>, Func<ReadOnlyMemory<byte>, Task>, ClientConnection, Task> handle) =>
                remote.RunAsync(async (ssl, request, token) =>
                {
                    StringAssert.StartsWith(request, $"GET {path} HTTP/1.1");
                    StringAssert.Contains(request, "Basic YmFja3VwOnRva2Vu");
                    using var socket = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
                    await socket.SendAsync(responder.PublicKey.AsMemory(), WebSocketMessageType.Binary, true, token);
                    var (connection, reply) = responder.Accept(await LocalSignalWebSocket.ReceiveAsync(socket, token));
                    using (connection)
                    {
                        await socket.SendAsync(reply.AsMemory(), WebSocketMessageType.Binary, true, token);
                        await handle(async () => connection.Receive(await LocalSignalWebSocket.ReceiveAsync(socket, token)),
                            bytes => socket.SendAsync(connection.Send(bytes.Span).AsMemory(),
                                WebSocketMessageType.Binary, true, token).AsTask(), connection);
                    }
                });
        }
    }

    private static Task<EnclaveConnection> Connect(Func<SvrbTests.FakeServer?> getServer, Action<SvrbTests.FakeServer?> setServer)
    {
        var remote = new EnclaveClientTests.FakeTransport();
        remote.Responses = (packet, _) =>
        {
            Request4 request = Request4.Parser.ParseFrom(packet);
            switch (request.InnerCase)
            {
                case Request4.InnerOneofCase.Create:
                    setServer(new SvrbTests.FakeServer(request.Create));
                    remote.Enqueue(new Response4 { Create = new Response4.Types.Create { Status = Status.Ok } });
                    break;
                case Request4.InnerOneofCase.Query:
                    remote.Enqueue(new Response4
                    {
                        Query = new Response4.Types.Query { Status = Status.Ok, TriesRemaining = getServer()!.Tries },
                    });
                    break;
                case Request4.InnerOneofCase.Restore1:
                    remote.Enqueue(Response4.Parser.ParseFrom(getServer()!.Start(packet).Span));
                    break;
                case Request4.InnerOneofCase.Restore2:
                    remote.Enqueue(Response4.Parser.ParseFrom(getServer()!.Complete(packet, remote.Transcript).Span));
                    break;
                case Request4.InnerOneofCase.Remove:
                    setServer(null);
                    remote.Enqueue(new Response4 { Remove = new Response4.Types.Remove() });
                    break;
                default:
                    throw new AssertFailedException("Unexpected request to the SVRB fake.");
            }
        };
        return remote.ConnectAsync();
    }

    /// <summary>Restores the last published backup after seeded uploads, crashes and enclave migrations.</summary>
    [TestMethod]
    [DataRow(0x5150)]
    [DataRow(0x2026)]
    [DataRow(0xAD)]
    [DataRow(0xFEED)]
    public async Task LatestBackupSurvivesSeededSchedules(int seed)
    {
        var random = new Random(seed);
        var clock = new FakeTimeProvider();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        for (int scenario = 0; scenario < 64; scenario++)
        {
            var plans = new Dictionary<string, byte[]>();
            var backends = new List<FakeBackend> { new(plans) };
            int current = 1;
            ReadOnlyMemory<byte> privateState = SvrbBackupChain.CreateNew(backends[0], Key);
            BackupStoreResult latest = await Upload();
            privateState = latest.NextBackupData;

            int steps = random.Next(20);
            for (int step = 0; step < steps; step++)
            {
                switch (random.Next(8))
                {
                    case 0:
                        await Upload();
                        break;
                    case 1:
                        latest = await Upload();
                        break;
                    case 2:
                        latest = await Upload();
                        privateState = latest.NextBackupData;
                        break;
                    case 3:
                        await Restore();
                        break;
                    case 4:
                        backends.Insert(0, new FakeBackend(plans));
                        current++;
                        break;
                    case 5:
                        if (current > 1)
                            current--;
                        break;
                    case 6:
                        if (backends.Count > current && backends.Take(backends.Count - 1).Any(backend => backend.HasData))
                            backends.RemoveAt(backends.Count - 1);
                        break;
                    case 7:
                        var failing = backends[random.Next(current)];
                        failing.FailWrites = true;
                        try
                        {
                            await Upload();
                        }
                        catch (IOException)
                        {
                            // A restore can supply prior data without requiring a write.
                        }
                        finally
                        {
                            failing.FailWrites = false;
                        }
                        break;
                }
            }
            await Restore();

            async Task<BackupStoreResult> Upload()
            {
                Task<BackupStoreResult> store = SvrbBackupChain.StoreAsync(backends.Take(current).ToArray(),
                    backends.Skip(current).ToArray(), Key, privateState, clock, stop.Token);
                clock.Advance(TimeSpan.FromSeconds(2));
                return await store.WaitAsync(stop.Token);
            }

            async Task Restore()
            {
                Task<BackupRestoreResult> restore = SvrbBackupChain.RestoreAsync(backends, Key, latest.Metadata, clock, stop.Token);
                clock.Advance(TimeSpan.FromSeconds(2));
                BackupRestoreResult result = await restore.WaitAsync(stop.Token);
                CollectionAssert.AreEqual(latest.ForwardSecrecyToken.ToArray(), result.ForwardSecrecyToken.ToArray(),
                    $"Seed {seed}, schedule {scenario}");
                privateState = result.NextBackupData;
            }
        }
    }

    /// <summary>Checks every ordered pair in the upstream error priority list, including stable ties.</summary>
    [TestMethod]
    public void BackupErrorPriority()
    {
        for (int first = 0; first < 11; first++)
        {
            for (int second = 0; second < 11; second++)
            {
                Exception a = MakeError(first);
                Exception b = MakeError(second);
                Assert.AreSame(first <= second ? a : b, SvrbBackupChain.Prioritize(a, b), $"First {first}, second {second}");
            }
        }

        static Exception MakeError(int rank) => rank switch
        {
            0 => new SvrbException(SvrbError.InvalidPreviousBackup),
            1 => new SvrbException(SvrbError.InvalidMetadata),
            2 => new CryptographicException(),
            3 => new AttestationException("attestation"),
            4 => new SvrbException(SvrbError.BadResponseStatus, status: Status.Error),
            5 => new SignalUpgradeException(HttpStatusCode.TooManyRequests,
                new Dictionary<string, IEnumerable<string>> { ["retry-after"] = ["1"] }, new IOException(), false),
            6 => new WebSocketException(),
            7 => new SignalUpgradeException(HttpStatusCode.BadGateway, null, new IOException(), true),
            8 => new TimeoutException(),
            9 => new SvrbException(SvrbError.RestoreFailed),
            _ => new SvrbException(SvrbError.BadResponseStatus, status: Status.Missing),
        };
    }

    private sealed class FakeBackend(Dictionary<string, byte[]>? sharedPlans = null) : ISvrbBackend
    {
        private readonly Dictionary<string, byte[]> plans = sharedPlans ?? [];
        private byte[]? stored;
        private string? passwordHash;

        internal int FinalizeCalls { get; private set; }
        internal int RestoreCalls { get; private set; }
        internal int RemoveCalls { get; private set; }
        internal bool FailWrites { get; set; }
        internal Func<CancellationToken, Task>? Finalization { get; init; }
        internal bool HasData => stored is not null;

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
            if (Finalization is not null)
                return Finalization(cancellationToken);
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
            cancellationToken.ThrowIfCancellationRequested();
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
