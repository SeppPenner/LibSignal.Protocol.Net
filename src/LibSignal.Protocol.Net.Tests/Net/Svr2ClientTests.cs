// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svr2.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Net;
using LibSignal.Net.Proto.Svr2;
using LibSignal.Service.MockServer;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Kind = LibSignal.Net.Proto.Svr2.Request.InnerOneofCase;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises SVR2 operation errors and restartable backup and migration phases.</summary>
[TestClass]
public sealed class Svr2ClientTests
{
    private static readonly byte[] Pin = Enumerable.Repeat((byte)7, 32).ToArray();
    private static readonly byte[] Data = Enumerable.Repeat((byte)42, 32).ToArray();
    private static readonly byte[] CurrentMeasurement = Enumerable.Repeat((byte)0xc0, 32).ToArray();
    private static readonly byte[] OtherMeasurement = Enumerable.Repeat((byte)0x0e, 32).ToArray();
    private static readonly SvrKey MigrationMasterKey = new(Enumerable.Repeat((byte)9, 32).ToArray());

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
        await state.FinishAsync(_ => throw new AssertFailedException("Completed backup contacted the enclave."));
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

    /// <summary>Keeps the upload pending after an exposure timeout and resumes with exposure alone.</summary>
    [TestMethod]
    public async Task ResumeTimedOutExposure()
    {
        var requests = new List<Kind>();
        var protocol = new DelegateProtocol(request =>
        {
            requests.Add(request.InnerCase);
            return request.InnerCase switch
            {
                Kind.Backup => new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Ok } },
                Kind.Expose when requests.Count == 2 => throw new TimeoutException(),
                Kind.Expose => new Response { Expose = new ExposeResponse { Status = ExposeResponse.Types.Status.Ok } },
                _ => throw new AssertFailedException(),
            };
        });
        var uploaded = await Svr2BackupSession.StartAsync(protocol, Pin, Data, 5);
        Assert.IsFalse(uploaded.IsComplete);
        var saved = Svr2BackupSession.Deserialize(uploaded.Serialize());
        await saved.FinishAsync(_ => Task.FromResult<ISvr2Protocol>(protocol));
        Assert.IsTrue(saved.IsComplete);
        CollectionAssert.AreEqual(new[] { Kind.Backup, Kind.Expose, Kind.Expose }, requests);
    }

    /// <summary>Classifies an explicit close separately from a lost socket.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task CloseBeforeReply(bool closeFrame)
    {
        using var remote = new EnclaveClientTests.FakeTransport();
        var disconnect = new IOException("Connection reset.");
        remote.Responses = (packet, _) =>
        {
            Assert.AreEqual(Kind.Delete, Request.Parser.ParseFrom(packet).InnerCase);
            if (!closeFrame)
                throw disconnect;
            remote.Enqueue(new EnclaveFrame(WebSocketMessageType.Close, CloseCode: 1000));
        };
        await using var client = new Svr2Client(await remote.ConnectAsync());
        if (closeFrame)
        {
            var error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() => Svr2Operations.DeleteAsync(client));
            Assert.AreEqual(Svr2Error.Protocol, error.Error);
        }
        else
            Assert.AreSame(disconnect, await Assert.ThrowsExactlyAsync<IOException>(() => Svr2Operations.DeleteAsync(client)));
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
        ISvr2Protocol fake = new DelegateProtocol(request =>
        {
            Assert.AreEqual(operation, request.InnerCase);
            return !wrongType ? new Response() : operation == Kind.Delete
                ? new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Ok } }
                : new Response { Delete = new DeleteResponse() };
        });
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
    [DataRow(RestoreResponse.Types.Status.Missing, 0u, Svr2Error.DataMissing)]
    [DataRow(RestoreResponse.Types.Status.PinMismatch, 2u, Svr2Error.PinMismatch)]
    [DataRow(RestoreResponse.Types.Status.Unset, 0u, Svr2Error.Protocol)]
    [DataRow(RestoreResponse.Types.Status.Error, 3u, Svr2Error.Protocol)]
    public async Task InvalidRestoreStatus(RestoreResponse.Types.Status status, uint tries, Svr2Error code)
    {
        ISvr2Protocol fake = new DelegateProtocol(_ => new Response { Restore = new RestoreResponse { Status = status, Tries = tries } });
        Svr2Exception error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() => Svr2Operations.RestoreAsync(fake, Pin));
        Assert.AreEqual(code, error.Error);
        Assert.AreEqual(code == Svr2Error.PinMismatch ? tries : null, error.TriesRemaining);
    }

    /// <summary>Distinguishes a missing enclave at upgrade from an absent backup or protocol failure.</summary>
    [TestMethod]
    [DataRow(404, true)]
    [DataRow(500, false)]
    [DataRow(0, false)]
    [DataRow(1, false)]
    public void OriginalEnclaveNotFound(int status, bool expected)
    {
        Exception error = status switch
        {
            0 => new Svr2Exception(Svr2Error.DataMissing, ""),
            1 => Svr2Operations.Protocol(""),
            _ => new SignalUpgradeException((HttpStatusCode)status, null, new IOException(), requireConfirmation: false),
        };
        Assert.AreEqual(expected, Svr2Operations.IsEnclaveNotFound(error));
    }

    /// <summary>Compares a finished backup and its exact protobuf after serialization and restoration.</summary>
    [TestMethod]
    public async Task OriginalBackupRoundTrip()
    {
        var fake = new Svr2Fake();
        var state = await Svr2BackupSession.StartAsync(fake, Pin, Data, 5);
        var expected = new BackupSession { IsCompleted = true };
        Assert.AreEqual(expected, BackupSession.Parser.ParseFrom(state.Serialize()));
        var restored = Svr2BackupSession.Deserialize(state.Serialize());
        Assert.IsTrue(restored.IsComplete);
        CollectionAssert.AreEqual(state.Serialize(), restored.Serialize());
    }

    /// <summary>Checks the original malformed PIN and protobuf cases in both persisted phases.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void OriginalSavedBackupValidation(bool complete)
    {
        var wire = new BackupSession { Pin = ByteString.CopyFrom(new byte[16]),
            Data = ByteString.CopyFrom(Data), MaxTries = 5, IsCompleted = complete };
        if (complete)
            Assert.IsTrue(Svr2BackupSession.Deserialize(wire.ToByteArray()).IsComplete);
        else
        {
            var error = Assert.ThrowsExactly<Svr2Exception>(() => Svr2BackupSession.Deserialize(wire.ToByteArray()));
            Assert.AreEqual(Svr2Error.Protocol, error.Error);
            Assert.AreEqual("Invalid saved SVR2 PIN length (16 bytes).", error.Message);
        }
        var decode = Assert.ThrowsExactly<Svr2Exception>(() => Svr2BackupSession.Deserialize(new byte[42]));
        Assert.AreEqual(Svr2Error.Protocol, decode.Error);
        Assert.IsInstanceOfType<InvalidProtocolBufferException>(decode.InnerException);
    }

    /// <summary>Keeps a staged backup pending after two rejected exposes and finishes with an expose-only request.</summary>
    [TestMethod]
    public async Task OriginalRejectedExposeThenResume()
    {
        ISvr2Protocol failed = new DelegateProtocol(request => request.InnerCase switch
        {
            Kind.Backup => new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Ok } },
            Kind.Expose => new Response { Expose = new ExposeResponse { Status = ExposeResponse.Types.Status.Error } },
            _ => throw new AssertFailedException("Unexpected backup request."),
        });
        var state = await Svr2BackupSession.StartAsync(failed, Pin, Data, 5);
        Assert.IsFalse(state.IsComplete);
        Assert.AreEqual(Svr2Error.Protocol, (await Assert.ThrowsExactlyAsync<Svr2Exception>(() =>
            state.FinishAsync(_ => Task.FromResult(failed)))).Error);
        Assert.IsFalse(state.IsComplete);
        var expected = new BackupSession { Pin = ByteString.CopyFrom(Pin), Data = ByteString.CopyFrom(Data), MaxTries = 5 };
        Assert.AreEqual(expected, BackupSession.Parser.ParseFrom(state.Serialize()));
        var retry = new DelegateProtocol(request =>
        {
            Assert.AreEqual(Kind.Expose, request.InnerCase);
            Assert.AreEqual(ByteString.CopyFrom(Data), request.Expose.Data);
            return new Response { Expose = new ExposeResponse { Status = ExposeResponse.Types.Status.Ok } };
        });
        await state.FinishAsync(_ => Task.FromResult<ISvr2Protocol>(retry));
        Assert.IsTrue(state.IsComplete);
    }

    /// <summary>Rejects the unset backup status and both unset and error expose statuses.</summary>
    [TestMethod]
    [DataRow(true, 0)]
    [DataRow(false, (int)ExposeResponse.Types.Status.Unset)]
    [DataRow(false, (int)ExposeResponse.Types.Status.Error)]
    public async Task OriginalNonOkBackupAndExpose(bool backup, int status)
    {
        var fake = new DelegateProtocol(request =>
        {
            Assert.AreEqual(backup ? Kind.Backup : Kind.Expose, request.InnerCase);
            return backup ? new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Unset } }
                : new Response { Expose = new ExposeResponse { Status = (ExposeResponse.Types.Status)status } };
        });
        var error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() => backup
            ? Svr2Operations.BackupAsync(fake, Pin, Data, 5) : Svr2Operations.ExposeAsync(fake, Data));
        Assert.AreEqual(Svr2Error.Protocol, error.Error);
    }

    /// <summary>Checks the inclusive SVR2 storage bounds at the managed wire boundary.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(15, false)]
    [DataRow(16, true)]
    [DataRow(17, true)]
    [DataRow(48, true)]
    [DataRow(49, false)]
    public async Task OriginalSvr2DataBounds(int size, bool accepted)
    {
        byte[] data = Enumerable.Repeat((byte)42, size).ToArray();
        int requests = 0;
        var fake = new DelegateProtocol(request =>
        {
            requests++;
            Assert.AreEqual(ByteString.CopyFrom(data), request.Backup.Data);
            return new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Ok } };
        });
        Task Backup() => Svr2Operations.BackupAsync(fake, Pin, data, 5);
        if (accepted)
            await Backup();
        else
            Assert.AreEqual(Svr2Error.Protocol, (await Assert.ThrowsExactlyAsync<Svr2Exception>(Backup)).Error);
        Assert.AreEqual(accepted ? 1 : 0, requests);
    }

    /// <summary>Round-trips both original persisted migration phases, including PIN, data and measurement.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void OriginalMigrationRoundTrip(bool complete)
    {
        var backup = complete ? new BackupSession { IsCompleted = true }
            : new BackupSession { Pin = ByteString.CopyFrom(Pin), Data = ByteString.CopyFrom(Data), MaxTries = 5 };
        var expected = new MigrationSession
        {
            Backup = ByteString.CopyFrom(backup.ToByteArray()),
            CurrentMrenclave = ByteString.CopyFrom(CurrentMeasurement),
        };
        var session = Svr2MigrationSession.Deserialize(expected.ToByteArray());
        Assert.AreEqual(complete, session.IsComplete);
        Assert.AreEqual(expected, MigrationSession.Parser.ParseFrom(session.Serialize()));
        CollectionAssert.AreEqual(expected.ToByteArray(), session.Serialize());
    }

    /// <summary>Checks the current enclave write, exact match, mismatch, saved-phase resume and measurement changes.</summary>
    [TestMethod]
    [DataRow("write")]
    [DataRow("existing")]
    [DataRow("mismatch")]
    [DataRow("resume")]
    [DataRow("already complete")]
    [DataRow("measurement changed")]
    public async Task OriginalMigrationActions(string scenario)
    {
        var pinHash = new PinHash(Enumerable.Repeat((byte)2, 32).ToArray(), Enumerable.Repeat((byte)0xfd, 32).ToArray());
        ByteString expectedPin = ByteString.CopyFrom(pinHash.GetAccessKey());
        ByteString expectedData = ByteString.CopyFrom(pinHash.EncodeMasterKey(MigrationMasterKey));
        var requests = new List<Kind>();
        var fake = new DelegateProtocol(request =>
        {
            requests.Add(request.InnerCase);
            switch (request.InnerCase)
            {
                case Kind.Restore:
                    Assert.AreEqual(expectedPin, request.Restore.Pin);
                    return new Response
                    {
                        Restore = scenario switch
                        {
                            "write" or "resume" => new RestoreResponse { Status = RestoreResponse.Types.Status.Missing },
                            "mismatch" => new RestoreResponse { Status = RestoreResponse.Types.Status.Ok, Tries = 5,
                                Data = ByteString.CopyFrom(new byte[48]) },
                            _ => new RestoreResponse { Status = RestoreResponse.Types.Status.Ok, Tries = 5, Data = expectedData },
                        },
                    };
                case Kind.Backup:
                    Assert.AreEqual(expectedPin, request.Backup.Pin);
                    Assert.AreEqual(expectedData, request.Backup.Data);
                    Assert.AreEqual(5u, request.Backup.MaxTries);
                    return new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Ok } };
                case Kind.Expose:
                    Assert.AreEqual(expectedData, request.Expose.Data);
                    return new Response { Expose = new ExposeResponse
                    {
                        Status = scenario == "resume" ? ExposeResponse.Types.Status.Error : ExposeResponse.Types.Status.Ok,
                    } };
                default:
                    throw new AssertFailedException("Unexpected migration request.");
            }
        });
        Svr2MigrationSession? previous = scenario switch
        {
            "already complete" => LoadCompleted(CurrentMeasurement),
            "measurement changed" => LoadCompleted(OtherMeasurement),
            _ => null,
        };
        int connections = 0;
        Task<ISvr2Protocol> Connect(CancellationToken _)
        {
            connections++;
            Assert.AreNotEqual("already complete", scenario);
            return Task.FromResult<ISvr2Protocol>(fake);
        }

        Task<Svr2MigrationSession> Migrate() => Svr2MigrationSession.MigrateAsync(previous, Connect,
            scenario == "already complete" ? NeverDerive : () => pinHash, CurrentMeasurement, MigrationMasterKey, 5);
        if (scenario == "mismatch")
        {
            Assert.AreEqual(Svr2Error.DataMismatch, (await Assert.ThrowsExactlyAsync<Svr2Exception>(Migrate)).Error);
            CollectionAssert.AreEqual(new[] { Kind.Restore }, requests);
            Assert.AreEqual(1, connections);
            return;
        }
        Svr2MigrationSession session = await Migrate();
        Kind[] expected = scenario switch
        {
            "write" or "resume" => [Kind.Restore, Kind.Backup, Kind.Expose],
            "already complete" => [],
            _ => [Kind.Restore],
        };
        CollectionAssert.AreEqual(expected, requests);
        Assert.AreEqual(scenario == "already complete" ? 0 : 1, connections);
        Assert.AreEqual(scenario != "resume", session.IsComplete);
        if (scenario == "already complete")
            CollectionAssert.AreEqual(previous!.Serialize(), session.Serialize());
        if (scenario == "resume")
        {
            var exposeOnly = new DelegateProtocol(request =>
            {
                requests.Add(request.InnerCase);
                Assert.AreEqual(Kind.Expose, request.InnerCase);
                Assert.AreEqual(expectedData, request.Expose.Data);
                return new Response { Expose = new ExposeResponse { Status = ExposeResponse.Types.Status.Ok } };
            });
            session = await Svr2MigrationSession.MigrateAsync(session, _ => Task.FromResult<ISvr2Protocol>(exposeOnly),
                NeverDerive, CurrentMeasurement, MigrationMasterKey, 5);
            CollectionAssert.AreEqual(new[] { Kind.Restore, Kind.Backup, Kind.Expose, Kind.Expose }, requests);
            Assert.IsTrue(session.IsComplete);
        }
        CollectionAssert.AreEqual(CurrentMeasurement, MigrationSession.Parser.ParseFrom(session.Serialize()).CurrentMrenclave.ToByteArray());

        static Svr2MigrationSession LoadCompleted(byte[] measurement) => Svr2MigrationSession.Deserialize(new MigrationSession
        {
            Backup = ByteString.CopyFrom(new BackupSession { IsCompleted = true }.ToByteArray()),
            CurrentMrenclave = ByteString.CopyFrom(measurement),
        }.ToByteArray());

        static PinHash NeverDerive() => throw new AssertFailedException("A saved migration must use its existing PIN data.");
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
        private readonly LocalSvr2Backup backup = new();
        private ByteString? stored;

        internal List<Kind> Requests { get; } = [];
        internal bool FailExpose { get; set; }

        internal Response Reply(Request request)
        {
            Requests.Add(request.InnerCase);
            if (request.InnerCase == Kind.Backup)
            {
                CollectionAssert.AreEqual(Pin, request.Backup.Pin.ToByteArray());
                Assert.AreEqual(5u, request.Backup.MaxTries);
                stored = request.Backup.Data;
            }
            if (request.InnerCase == Kind.Expose)
            {
                if (FailExpose)
                    throw new IOException("Fake transport interrupted after upload.");
                Assert.AreEqual(stored, request.Expose.Data);
            }
            Assert.IsTrue(request.InnerCase is Kind.Backup or Kind.Expose or Kind.Restore or Kind.Delete);
            return backup.Reply(request);
        }

        /// <inheritdoc/>
        public Task<Response> ExchangeAsync(Request request, CancellationToken cancellationToken = default) =>
            Task.FromResult(Reply(request));
    }
}
