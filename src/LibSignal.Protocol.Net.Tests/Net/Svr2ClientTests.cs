// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svr2.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Net;
using LibSignal.Net.Proto.Svr2;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Kind = LibSignal.Net.Proto.Svr2.Request.InnerOneofCase;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises SVR2 operation errors and restartable backup and migration phases.</summary>
[TestClass]
public sealed class Svr2ClientTests
{
    private static readonly byte[] Pin = Enumerable.Repeat((byte)7, 32).ToArray();
    private static readonly byte[] Data = Enumerable.Repeat((byte)42, 32).ToArray();

    /// <summary>Exercises backup, exposure, restore and delete over the attested transport.</summary>
    [TestMethod]
    public async Task BackupRestoreAndDelete()
    {
        var fake = new Svr2Fake();
        using var remote = new EnclaveClientTests.FakeTransport();
        remote.Responses = (packet, _) => remote.Enqueue(fake.Reply(Request.Parser.ParseFrom(packet)));
        await using var client = new Svr2Client(await remote.ConnectAsync());
        Svr2BackupSession state = await Svr2BackupSession.StartAsync(client, Pin, Data, 5);
        Assert.IsTrue(Svr2BackupSession.Deserialize(state.Serialize()).IsComplete);
        Svr2RestoreResult result = await Svr2Operations.RestoreAsync(client, Pin);
        CollectionAssert.AreEqual(Data, result.Data.ToArray());
        Assert.AreEqual(5u, result.TriesRemaining);
        await Svr2Operations.DeleteAsync(client);
        CollectionAssert.AreEqual(new[] { Kind.Backup, Kind.Expose, Kind.Restore, Kind.Delete }, fake.Requests);
    }

    /// <summary>Retries only the expose phase after restoring a pending session from bytes.</summary>
    [TestMethod]
    public async Task ResumeExposure()
    {
        var fake = new Svr2Fake { FailExpose = true };
        Svr2BackupSession first = await Svr2BackupSession.StartAsync(fake, Pin, Data, 5);
        Assert.IsFalse(first.IsComplete);
        Svr2BackupSession session = Svr2BackupSession.Deserialize(first.Serialize());
        fake.FailExpose = false;
        await session.FinishAsync(_ => Task.FromResult<ISvr2Protocol>(fake));
        Assert.IsTrue(session.IsComplete);
        await session.FinishAsync(_ => throw new AssertFailedException("Completed backup contacted the server."));
        CollectionAssert.AreEqual(new[] { Kind.Backup, Kind.Expose, Kind.Expose }, fake.Requests);
    }

    /// <summary>Validates pending backup fields and accepts already-completed sessions.</summary>
    [TestMethod]
    [DataRow(16, 32, 5u)]
    [DataRow(32, 15, 5u)]
    [DataRow(32, 49, 5u)]
    [DataRow(32, 48, 0u)]
    [DataRow(32, 48, 256u)]
    public void InvalidSavedState(int pinLength, int dataLength, uint tries)
    {
        var wire = new BackupSession { Pin = ByteString.CopyFrom(new byte[pinLength]),
            Data = ByteString.CopyFrom(new byte[dataLength]), MaxTries = tries };
        Assert.ThrowsExactly<Svr2Exception>(() => Svr2BackupSession.Deserialize(wire.ToByteArray()));
        wire.IsCompleted = true;
        Assert.IsTrue(Svr2BackupSession.Deserialize(wire.ToByteArray()).IsComplete);
        Assert.ThrowsExactly<Svr2Exception>(() => Svr2BackupSession.Deserialize([0xff]));
    }

    /// <summary>Rejects missing response kinds in each protocol operation.</summary>
    [TestMethod]
    [DataRow(Kind.Backup, false)]
    [DataRow(Kind.Expose, false)]
    [DataRow(Kind.Restore, false)]
    [DataRow(Kind.Delete, false)]
    [DataRow(Kind.Backup, true)]
    [DataRow(Kind.Expose, true)]
    [DataRow(Kind.Restore, true)]
    [DataRow(Kind.Delete, true)]
    public async Task UnexpectedResponse(Kind operation, bool wrongType)
    {
        ISvr2Protocol fake = new DelegateProtocol(_ => !wrongType ? new Response() :
            operation == Kind.Delete ? new Response { Expose = new ExposeResponse() } :
            new Response { Delete = new DeleteResponse() });
        Svr2Exception error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() => operation switch
        {
            Kind.Backup => Svr2Operations.BackupAsync(fake, Pin, Data, 5),
            Kind.Expose => Svr2Operations.ExposeAsync(fake, Data),
            Kind.Restore => Svr2Operations.RestoreAsync(fake, Pin),
            _ => Svr2Operations.DeleteAsync(fake),
        });
        Assert.AreEqual(Svr2Error.Protocol, error.Error);
    }

    /// <summary>Maps the restore status and retains the remaining-tries count for a rejected PIN.</summary>
    [TestMethod]
    [DataRow(RestoreResponse.Types.Status.Missing, Svr2Error.DataMissing)]
    [DataRow(RestoreResponse.Types.Status.PinMismatch, Svr2Error.PinMismatch)]
    [DataRow(RestoreResponse.Types.Status.Unset, Svr2Error.Protocol)]
    [DataRow(RestoreResponse.Types.Status.Error, Svr2Error.Protocol)]
    public async Task InvalidRestoreStatus(RestoreResponse.Types.Status status, Svr2Error code)
    {
        ISvr2Protocol fake = new DelegateProtocol(_ => new Response { Restore = new RestoreResponse { Status = status, Tries = 3 } });
        Svr2Exception error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() => Svr2Operations.RestoreAsync(fake, Pin));
        Assert.AreEqual(code, error.Error);
        Assert.AreEqual(code == Svr2Error.PinMismatch ? 3u : null, error.TriesRemaining);
    }

    /// <summary>Resumes a pending migration and avoids requests to an already migrated enclave.</summary>
    [TestMethod]
    public async Task MigrationPhases()
    {
        var fake = new Svr2Fake { FailExpose = true };
        var pin = new PinHash(Data, Pin);
        var key = new SvrKey(Data);
        byte[] destination = new byte[32];
        Svr2MigrationSession first = await Svr2MigrationSession.MigrateAsync(null, Connect, () => pin, destination, key, 5);
        Assert.IsFalse(first.IsComplete);
        fake.FailExpose = false;
        var resumed = Svr2MigrationSession.Deserialize(first.Serialize());
        Svr2MigrationSession complete = await Svr2MigrationSession.MigrateAsync(resumed, Connect, NeverDerive, destination, key, 5);
        Assert.IsTrue(complete.IsComplete);
        await Svr2MigrationSession.MigrateAsync(complete, _ => throw new AssertFailedException("Migration reconnected."),
            NeverDerive, destination, key, 5);
        CollectionAssert.AreEqual(new[] { Kind.Restore, Kind.Backup, Kind.Expose, Kind.Expose }, fake.Requests);

        fake.Requests.Clear();
        destination[0] = 1;
        await Svr2MigrationSession.MigrateAsync(complete, Connect, () => pin, destination, key, 5);
        CollectionAssert.AreEqual(new[] { Kind.Restore }, fake.Requests);
        var otherKey = new SvrKey(new byte[32]);
        var error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() =>
            Svr2MigrationSession.MigrateAsync(null, Connect, () => pin, destination, otherKey, 5));
        Assert.AreEqual(Svr2Error.DataMismatch, error.Error);

        Task<ISvr2Protocol> Connect(CancellationToken _) => Task.FromResult<ISvr2Protocol>(fake);
        static PinHash NeverDerive() => throw new AssertFailedException("The saved migration should use its existing PIN data.");
    }

    private sealed class DelegateProtocol(Func<Request, Response> reply) : ISvr2Protocol
    {
        /// <inheritdoc/>
        public Task<Response> ExchangeAsync(Request request, CancellationToken cancellationToken = default) =>
            Task.FromResult(reply(request));
    }

    private sealed class Svr2Fake : ISvr2Protocol
    {
        private ByteString? stored;
        private bool exposed;

        internal List<Kind> Requests { get; } = [];
        internal bool FailExpose { get; set; }

        internal Response Reply(Request request)
        {
            Requests.Add(request.InnerCase);
            switch (request.InnerCase)
            {
                case Kind.Backup:
                    CollectionAssert.AreEqual(Pin, request.Backup.Pin.ToByteArray());
                    Assert.AreEqual(5u, request.Backup.MaxTries);
                    stored = request.Backup.Data;
                    return new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Ok } };
                case Kind.Expose:
                    if (FailExpose)
                        throw new IOException("Fake transport interrupted after upload.");
                    Assert.AreEqual(stored, request.Expose.Data);
                    exposed = true;
                    return new Response { Expose = new ExposeResponse { Status = ExposeResponse.Types.Status.Ok } };
                case Kind.Restore:
                    return new Response { Restore = exposed
                        ? new RestoreResponse { Status = RestoreResponse.Types.Status.Ok, Tries = 5, Data = stored }
                        : new RestoreResponse { Status = RestoreResponse.Types.Status.Missing } };
                case Kind.Delete:
                    exposed = false;
                    stored = null;
                    return new Response { Delete = new DeleteResponse() };
                default:
                    throw new AssertFailedException("Unexpected SVR2 fake request.");
            }
        }

        /// <inheritdoc/>
        public Task<Response> ExchangeAsync(Request request, CancellationToken cancellationToken = default) =>
            Task.FromResult(Reply(request));
    }
}
