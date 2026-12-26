// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svr2.rs, rust/net/src/svr2/types.rs and rust/net/src/svr2/ops.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Net.Proto.Svr2;
using WireBackup = LibSignal.Net.Proto.Svr2.BackupSession;
using WireMigration = LibSignal.Net.Proto.Svr2.MigrationSession;

namespace LibSignal.Net;

/// <summary>Identifies a Secure Value Recovery v2 error.</summary>
public enum Svr2Error
{
    /// <summary>The request, response or saved session violates the protocol.</summary>
    Protocol,
    /// <summary>The server has no exposed data for this account.</summary>
    DataMissing,
    /// <summary>The restore PIN did not match.</summary>
    PinMismatch,
    /// <summary>The server's master key ciphertext differs from the local key.</summary>
    DataMismatch,
    /// <summary>The restored master key ciphertext failed authentication.</summary>
    DecryptionFailed,
}

/// <summary>A failure during an SVR2 operation.</summary>
public sealed class Svr2Exception : IOException
{
    internal Svr2Exception(Svr2Error error, string message, uint? remaining = null, Exception? inner = null)
        : base(message, inner) => (Error, TriesRemaining) = (error, remaining);

    /// <summary>Gets the SVR2 protocol error.</summary>
    public Svr2Error Error { get; }
    /// <summary>Gets the number of tries remaining after a PIN mismatch.</summary>
    public uint? TriesRemaining { get; }
}

/// <summary>Exchanges the SVR2 wire requests and responses with a remote service or a test implementation.</summary>
public interface ISvr2Protocol
{
    /// <summary>Sends one request and returns its response.</summary>
    Task<Response> ExchangeAsync(Request request, CancellationToken cancellationToken = default);
}

/// <summary>Implements SVR2 protocol operations over an attested enclave connection.</summary>
public sealed class Svr2Client : ISvr2Protocol, IAsyncDisposable
{
    private readonly EnclaveConnection connection;

    /// <summary>Creates a client that owns the supplied attested connection.</summary>
    public Svr2Client(EnclaveConnection connection) => this.connection = connection;

    /// <inheritdoc/>
    public async Task<Response> ExchangeAsync(Request request, CancellationToken cancellationToken = default)
    {
        try
        {
            return await connection.ExchangeAsync(request.ToByteArray(), Response.Parser, cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new Svr2Exception(Svr2Error.Protocol, "Unable to decode the SVR2 response.", inner: error);
        }
        catch (EnclaveClosedException error)
        {
            throw new Svr2Exception(Svr2Error.Protocol, error.Message, inner: error);
        }
    }

    /// <summary>Releases the owned attested connection.</summary>
    public ValueTask DisposeAsync() => connection.DisposeAsync();
}

/// <summary>The data and remaining attempts returned by an SVR2 restore.</summary>
/// <param name="Data">The bytes stored on the server.</param>
/// <param name="TriesRemaining">The number of attempts remaining.</param>
public sealed record Svr2RestoreResult(ReadOnlyMemory<byte> Data, uint TriesRemaining);

/// <summary>Builds and validates protocol messages for SVR2 operations.</summary>
public static class Svr2Operations
{
    /// <summary>Recognizes an upgrade rejection for an absent or decommissioned SVR2 enclave.</summary>
    public static bool IsEnclaveNotFound(Exception error) =>
        error is SignalUpgradeException { StatusCode: HttpStatusCode.NotFound, IsServerRejection: true };

    /// <summary>Uploads the SVR2 data. After success, retry exposure independently of backup.</summary>
    public static async Task BackupAsync(ISvr2Protocol connection, ReadOnlyMemory<byte> pin, ReadOnlyMemory<byte> data,
        uint maxTries, CancellationToken cancellationToken = default)
    {
        ValidateBackup(pin, data, maxTries);
        Response response = await connection.ExchangeAsync(new Request
        {
            Backup = new BackupRequest { Pin = ByteString.CopyFrom(pin.Span), Data = ByteString.CopyFrom(data.Span), MaxTries = maxTries },
        }, cancellationToken).ConfigureAwait(false);
        if (response.Backup?.Status != BackupResponse.Types.Status.Ok)
            throw Protocol("Unexpected SVR2 backup response.");
    }

    /// <summary>Exposes an uploaded backup for restoration.</summary>
    public static async Task ExposeAsync(ISvr2Protocol connection, ReadOnlyMemory<byte> data,
        CancellationToken cancellationToken = default)
    {
        ValidateData(data);
        Response response = await connection.ExchangeAsync(new Request
        {
            Expose = new ExposeRequest { Data = ByteString.CopyFrom(data.Span) },
        }, cancellationToken).ConfigureAwait(false);
        if (response.Expose?.Status != ExposeResponse.Types.Status.Ok)
            throw Protocol("Unexpected SVR2 expose response.");
    }

    /// <summary>Restores the currently exposed backup using a 32-byte PIN access key.</summary>
    public static async Task<Svr2RestoreResult> RestoreAsync(ISvr2Protocol connection, ReadOnlyMemory<byte> pin,
        CancellationToken cancellationToken = default)
    {
        ValidatePin(pin);
        Response response = await connection.ExchangeAsync(new Request
        {
            Restore = new RestoreRequest { Pin = ByteString.CopyFrom(pin.Span) },
        }, cancellationToken).ConfigureAwait(false);
        RestoreResponse restored = response.Restore ?? throw Protocol("Unexpected SVR2 restore response.");
        return restored.Status switch
        {
            RestoreResponse.Types.Status.Ok => new Svr2RestoreResult(restored.Data.Memory, restored.Tries),
            RestoreResponse.Types.Status.Missing => throw new Svr2Exception(Svr2Error.DataMissing, "No exposed SVR2 backup was found."),
            RestoreResponse.Types.Status.PinMismatch => throw new Svr2Exception(Svr2Error.PinMismatch,
                "The SVR2 PIN access key did not match.", restored.Tries),
            _ => throw Protocol("Unexpected SVR2 restore status."),
        };
    }

    /// <summary>Deletes an SVR2 backup.</summary>
    public static async Task DeleteAsync(ISvr2Protocol connection, CancellationToken cancellationToken = default)
    {
        Response response = await connection.ExchangeAsync(new Request { Delete = new DeleteRequest() }, cancellationToken).ConfigureAwait(false);
        if (response.Delete is null)
            throw Protocol("Unexpected SVR2 delete response.");
    }

    /// <summary>Restores and authenticates a master key with the supplied PIN hash.</summary>
    public static async Task<(SvrKey Key, uint TriesRemaining)> RestoreMasterKeyAsync(ISvr2Protocol connection, PinHash pin,
        CancellationToken cancellationToken = default)
    {
        byte[] access = pin.GetAccessKey();
        try
        {
            Svr2RestoreResult restored = await RestoreAsync(connection, access, cancellationToken).ConfigureAwait(false);
            SvrKey? key = restored.Data.Length == 48 ? pin.DecodeMasterKey(restored.Data.Span) : null;
            return (key ?? throw new Svr2Exception(Svr2Error.DecryptionFailed, "SVR2 master key authentication failed."),
                restored.TriesRemaining);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(access);
        }
    }

    internal static Svr2Exception Protocol(string message) => new(Svr2Error.Protocol, message);

    internal static void ValidateBackup(ReadOnlyMemory<byte> pin, ReadOnlyMemory<byte> data, uint maxTries)
    {
        ValidatePin(pin);
        ValidateData(data);
        if (maxTries is < 1 or > 255)
            throw Protocol("SVR2 max tries must be between 1 and 255.");
    }

    private static void ValidatePin(ReadOnlyMemory<byte> pin)
    {
        if (pin.Length != 32)
            throw Protocol("SVR2 requires a 32-byte PIN access key.");
    }

    private static void ValidateData(ReadOnlyMemory<byte> data)
    {
        if (data.Length is < 16 or > 48)
            throw Protocol("SVR2 data must be between 16 and 48 bytes.");
    }
}

/// <summary>Persists the two-phase SVR2 backup and resumes the expose phase after an interruption.</summary>
public sealed class Svr2BackupSession
{
    private readonly SemaphoreSlim finishGate = new(1, 1);
    private WireBackup wire;

    private Svr2BackupSession(WireBackup wire) => this.wire = wire;

    /// <summary>Indicates that both the upload and expose requests succeeded.</summary>
    public bool IsComplete => Volatile.Read(ref wire).IsCompleted;

    /// <summary>Serializes the backup session for durable storage.</summary>
    public byte[] Serialize() => Volatile.Read(ref wire).ToByteArray();

    /// <summary>Loads a persisted backup session and validates its pending data.</summary>
    public static Svr2BackupSession Deserialize(ReadOnlySpan<byte> bytes)
    {
        WireBackup state;
        try
        {
            state = WireBackup.Parser.ParseFrom(bytes);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new Svr2Exception(Svr2Error.Protocol, "Unable to decode the saved SVR2 backup.", inner: error);
        }
        if (state.IsCompleted)
            return Completed();
        if (state.Pin.Length != 32)
            throw Svr2Operations.Protocol(FormattableString.Invariant($"Invalid saved SVR2 PIN length ({state.Pin.Length} bytes)."));
        Svr2Operations.ValidateBackup(state.Pin.Memory, state.Data.Memory, state.MaxTries);
        return new Svr2BackupSession(state);
    }

    /// <summary>Uploads the backup and attempts exposure, returning a pending session if exposure fails.</summary>
    public static async Task<Svr2BackupSession> StartAsync(ISvr2Protocol connection, ReadOnlyMemory<byte> pin,
        ReadOnlyMemory<byte> data, uint maxTries, CancellationToken cancellationToken = default)
    {
        var session = await UploadAsync(connection, pin, data, maxTries, cancellationToken).ConfigureAwait(false);
        try
        {
            await Svr2Operations.ExposeAsync(connection, session.wire.Data.Memory, cancellationToken).ConfigureAwait(false);
            return Completed();
        }
        catch (Exception error) when (error is IOException or CryptographicException or WebSocketException
            or OperationCanceledException or TimeoutException)
        {
            return session;
        }
    }

    internal static async Task<Svr2BackupSession> UploadAsync(ISvr2Protocol connection, ReadOnlyMemory<byte> pin,
        ReadOnlyMemory<byte> data, uint maxTries, CancellationToken cancellationToken)
    {
        var session = FromUploaded(pin, data, maxTries);
        var saved = session.wire;
        await Svr2Operations.BackupAsync(connection, saved.Pin.Memory, saved.Data.Memory, maxTries, cancellationToken)
            .ConfigureAwait(false);
        return session;
    }

    /// <summary>Resumes exposure if necessary, without uploading the backup again.</summary>
    public async Task FinishAsync(Func<CancellationToken, Task<ISvr2Protocol>> connect, CancellationToken cancellationToken = default)
    {
        await finishGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (IsComplete)
                return;
            ISvr2Protocol connection = await connect(cancellationToken).ConfigureAwait(false);
            try
            {
                await Svr2Operations.ExposeAsync(connection, wire.Data.Memory, cancellationToken).ConfigureAwait(false);
                Volatile.Write(ref wire, new WireBackup { IsCompleted = true });
            }
            finally
            {
                if (connection is IAsyncDisposable disposable)
                    await disposable.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            finishGate.Release();
        }
    }

    internal static Svr2BackupSession Completed() => new(new WireBackup { IsCompleted = true });

    internal static Svr2BackupSession FromUploaded(ReadOnlyMemory<byte> pin, ReadOnlyMemory<byte> data, uint maxTries)
    {
        Svr2Operations.ValidateBackup(pin, data, maxTries);
        return new Svr2BackupSession(new WireBackup
        {
            Pin = ByteString.CopyFrom(pin.Span),
            Data = ByteString.CopyFrom(data.Span),
            MaxTries = maxTries,
        });
    }
}

/// <summary>A resumable migration to a specific SVR2 enclave measurement.</summary>
public sealed class Svr2MigrationSession
{
    private readonly Svr2BackupSession backup;
    private readonly ByteString measurement;

    private Svr2MigrationSession(Svr2BackupSession backup, ByteString measurement) =>
        (this.backup, this.measurement) = (backup, measurement);

    /// <summary>Indicates whether the current enclave can restore the migrated key.</summary>
    public bool IsComplete => backup.IsComplete;

    /// <summary>Serializes the migration for durable storage.</summary>
    public byte[] Serialize() => new WireMigration
    {
        Backup = ByteString.CopyFrom(backup.Serialize()),
        CurrentMrenclave = measurement,
    }.ToByteArray();

    /// <summary>Loads a saved migration and validates its backup phase.</summary>
    public static Svr2MigrationSession Deserialize(ReadOnlySpan<byte> bytes)
    {
        try
        {
            WireMigration wire = WireMigration.Parser.ParseFrom(bytes);
            return new Svr2MigrationSession(Svr2BackupSession.Deserialize(wire.Backup.Span), wire.CurrentMrenclave);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new Svr2Exception(Svr2Error.Protocol, "Unable to decode the saved SVR2 migration.", inner: error);
        }
    }

    /// <summary>Migrates a local master key or finishes an existing migration to the configured enclave.</summary>
    public static async Task<Svr2MigrationSession> MigrateAsync(Svr2MigrationSession? previous,
        Func<CancellationToken, Task<ISvr2Protocol>> connect, Func<PinHash> pinHash,
        ReadOnlyMemory<byte> measurement, SvrKey masterKey, uint maxTries, CancellationToken cancellationToken = default)
    {
        if (previous is not null && previous.measurement.Span.SequenceEqual(measurement.Span))
        {
            if (!previous.IsComplete)
                await previous.backup.FinishAsync(connect, cancellationToken).ConfigureAwait(false);
            return previous;
        }

        ByteString selected = ByteString.CopyFrom(measurement.Span);
        PinHash pin = pinHash();
        byte[] access = pin.GetAccessKey();
        byte[] encoded = pin.EncodeMasterKey(masterKey);
        try
        {
            ISvr2Protocol connection = await connect(cancellationToken).ConfigureAwait(false);
            try
            {
                Svr2BackupSession session;
                try
                {
                    Svr2RestoreResult stored = await Svr2Operations.RestoreAsync(connection, access, cancellationToken).ConfigureAwait(false);
                    if (!CryptographicOperations.FixedTimeEquals(stored.Data.Span, encoded))
                        throw new Svr2Exception(Svr2Error.DataMismatch, "The current SVR2 enclave holds a different master key.");
                    session = Svr2BackupSession.Completed();
                }
                catch (Svr2Exception error) when (error.Error == Svr2Error.DataMissing)
                {
                    session = await Svr2BackupSession.StartAsync(connection, access, encoded, maxTries, cancellationToken).ConfigureAwait(false);
                }
                return new Svr2MigrationSession(session, selected);
            }
            finally
            {
                if (connection is IAsyncDisposable disposable)
                    await disposable.DisposeAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(access);
            CryptographicOperations.ZeroMemory(encoded);
        }
    }
}
