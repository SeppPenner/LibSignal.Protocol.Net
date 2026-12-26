// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/svrb.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.WebSockets;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Attest;
using LibSignal.Crypto;
using LibSignal.Svrb;
using LibSignal.Svrb.Proto;
using Backup4 = LibSignal.Svrb.Backup4;
using Status = LibSignal.Svrb.Proto.Response4.Types.Status;

namespace LibSignal.Net;

/// <summary>The forward secrecy token and serialized artifacts produced when storing a backup.</summary>
/// <param name="ForwardSecrecyToken">The 32-byte token used for backup encryption.</param>
/// <param name="NextBackupData">Private data to persist for the next backup.</param>
/// <param name="Metadata">Public recovery metadata to store with the backup file.</param>
public sealed record BackupStoreResult(ReadOnlyMemory<byte> ForwardSecrecyToken, ReadOnlyMemory<byte> NextBackupData,
    ReadOnlyMemory<byte> Metadata);

/// <summary>The recovered token and serialized state for the next backup.</summary>
/// <param name="ForwardSecrecyToken">The recovered 32-byte token.</param>
/// <param name="NextBackupData">Private data to persist for the next backup.</param>
public sealed record BackupRestoreResult(ReadOnlyMemory<byte> ForwardSecrecyToken, ReadOnlyMemory<byte> NextBackupData);

/// <summary>Maintains the forward secrecy chain for a sequence of message backups.</summary>
public static class SvrbBackupChain
{
    private const int SecretSize = 32;
    private const int TagSize = 16;
    private const int ConnectionDelayMilliseconds = 50;

    /// <summary>Prepares the private state for the first backup in a new chain.</summary>
    public static byte[] CreateNew(ISvrbBackend backend, BackupKey backupKey) => Prepare(backend, backupKey).ToByteArray();

    /// <summary>Stores the previous recovery plan, when needed, and prepares metadata for the next backup file.</summary>
    public static Task<BackupStoreResult> StoreAsync(IReadOnlyList<ISvrbBackend> current, IReadOnlyList<ISvrbBackend> previous,
        BackupKey backupKey, ReadOnlyMemory<byte> previousData, CancellationToken cancellationToken = default) =>
        StoreAsync(current, previous, backupKey, previousData, TimeProvider.System, cancellationToken);

    internal static async Task<BackupStoreResult> StoreAsync(IReadOnlyList<ISvrbBackend> current,
        IReadOnlyList<ISvrbBackend> previous, BackupKey backupKey, ReadOnlyMemory<byte> previousData, TimeProvider clock,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfZero(current.Count);
        NextBackupPb prior = Parse(NextBackupPb.Parser, previousData, SvrbError.InvalidPreviousBackup);
        Backup4? upload = null;
        ByteString previousPassword;
        ReadOnlyMemory<byte> previousEncryption;
        if (prior.Backup is { } stored && stored.Backup4 is not null)
        {
            upload = Backup4.FromProtobuf(stored.Backup4);
            previousPassword = stored.PwSalt;
            previousEncryption = upload.Output;
        }
        else if (prior.Restore is { } restored)
        {
            previousPassword = restored.PwSalt;
            previousEncryption = restored.EncSalt.Memory;
        }
        else
        {
            throw new SvrbException(SvrbError.InvalidPreviousBackup);
        }
        if (previousPassword.Length != SecretSize || previousEncryption.Length != SecretSize)
            throw new SvrbException(SvrbError.InvalidPreviousBackup);

        NextBackupPb next = Prepare(current[0], backupKey);
        byte[] token = RandomNumberGenerator.GetBytes(SecretSize);
        byte[] nonce = RandomNumberGenerator.GetBytes(Aes256Ctr32.NonceSize);
        var metadata = new MetadataPb { Iv = ByteString.CopyFrom(nonce) };
        metadata.Pair.Add(CreatePair(backupKey, previousPassword, previousEncryption.Span, nonce, token));
        metadata.Pair.Add(CreatePair(backupKey, next.Backup.PwSalt, next.Backup.Backup4.Output.Span, nonce, token));
        if (upload is not null)
        {
            await FinalizeCurrentAsync(current, upload, cancellationToken).ConfigureAwait(false);
            await Task.WhenAll(previous.Select((backend, index) => RemoveOne(backend, index, clock, cancellationToken)))
                .ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }

        return new BackupStoreResult(token, next.ToByteArray(), metadata.ToByteArray());
    }

    private static async Task FinalizeCurrentAsync(IReadOnlyList<ISvrbBackend> current, Backup4 upload,
        CancellationToken cancellationToken)
    {
        var cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var pending = current.Select(async backend =>
            await backend.FinalizeAsync(upload, cancellation.Token).ConfigureAwait(false)).ToList();
        try
        {
            while (pending.Count > 0)
            {
                Task finished = await Task.WhenAny(pending).WaitAsync(cancellationToken).ConfigureAwait(false);
                pending.Remove(finished);
                await finished.ConfigureAwait(false);
            }
            cancellation.Dispose();
        }
        catch
        {
            _ = CancelAndObserveAsync(cancellation, pending);
            throw;
        }
    }

    private static async Task CancelAndObserveAsync(CancellationTokenSource cancellation, List<Task> pending)
    {
        using (cancellation)
        {
            try
            {
                await Task.WhenAll(Task.WhenAll(pending), cancellation.CancelAsync()).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // The caller already received the write failure or cancellation.
            }
        }
    }

    /// <summary>Recovers the file token from the first valid combination of backup backend and metadata entry.</summary>
    public static Task<BackupRestoreResult> RestoreAsync(IReadOnlyList<ISvrbBackend> backends,
        BackupKey backupKey, ReadOnlyMemory<byte> fileMetadata, CancellationToken cancellationToken = default) =>
        RestoreAsync(backends, backupKey, fileMetadata, TimeProvider.System, cancellationToken);

    internal static async Task<BackupRestoreResult> RestoreAsync(IReadOnlyList<ISvrbBackend> backends,
        BackupKey backupKey, ReadOnlyMemory<byte> fileMetadata, TimeProvider clock, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfZero(backends.Count);
        MetadataPb metadata = Parse(MetadataPb.Parser, fileMetadata, SvrbError.InvalidMetadata);
        if (metadata.Pair.Count == 0)
            throw new SvrbException(SvrbError.InvalidMetadata, detail: "No recovery pairs.");
        if (metadata.Pair.Count > 2)
            throw new SvrbException(SvrbError.InvalidMetadata, detail: "Too many recovery pairs.");
        if (metadata.Iv.Length != Aes256Ctr32.NonceSize)
            throw new SvrbException(SvrbError.InvalidMetadata, detail: "Invalid nonce length.");

        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var attempts = new List<Task<(BackupRestoreResult? Result, Exception? Error)>>();
        for (int i = 0; i < backends.Count; i++)
            for (int j = 0; j < metadata.Pair.Count; j++)
                attempts.Add(TryRestore(backends[i], backupKey, metadata.Iv, metadata.Pair[j],
                    i * metadata.Pair.Count + j, clock, cancellation.Token));

        Exception? mostImportant = null;
        while (attempts.Count > 0)
        {
            var completed = await Task.WhenAny(attempts).ConfigureAwait(false);
            attempts.Remove(completed);
            var (result, error) = await completed.ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (result is not null)
            {
                await cancellation.CancelAsync().ConfigureAwait(false);
                return result;
            }
            mostImportant = Prioritize(mostImportant, error!);
        }
        ExceptionDispatchInfo.Throw(mostImportant!);
        return null!;
    }

    /// <summary>Removes the backup from all configured backends and reports failures from current backends.</summary>
    public static Task RemoveAsync(IReadOnlyList<ISvrbBackend> current, IReadOnlyList<ISvrbBackend> previous,
        CancellationToken cancellationToken = default) => RemoveAsync(current, previous, TimeProvider.System, cancellationToken);

    internal static async Task RemoveAsync(IReadOnlyList<ISvrbBackend> current, IReadOnlyList<ISvrbBackend> previous,
        TimeProvider clock, CancellationToken cancellationToken = default)
    {
        Exception?[] errors = await Task.WhenAll(current.Concat(previous).Select((backend, index) =>
            RemoveOne(backend, index, clock, cancellationToken))).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        Exception? mostImportant = errors.Take(current.Count).OfType<Exception>().Aggregate(
            (Exception?)null, (prior, next) => Prioritize(prior, next));
        if (mostImportant is not null)
            ExceptionDispatchInfo.Throw(mostImportant);
    }

    private static NextBackupPb Prepare(ISvrbBackend backend, BackupKey backupKey)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SecretSize);
        byte[] password = backupKey.DeriveForwardSecrecyPassword(salt);
        try
        {
            return new NextBackupPb
            {
                Backup = new NextBackupPb.Types.Backup
                {
                    PwSalt = ByteString.CopyFrom(salt),
                    Backup4 = backend.Prepare(password).ToProtobuf(),
                },
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }

    private static MetadataPb.Types.Pair CreatePair(BackupKey backupKey, ByteString passwordSalt,
        ReadOnlySpan<byte> encryptionSalt, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> token)
    {
        var (cipherKey, macKey) = backupKey.DeriveForwardSecrecyEncryptionKey(encryptionSalt);
        try
        {
            byte[] output = EncryptRecoveryPayload(cipherKey, macKey, nonce, token);
            return new MetadataPb.Types.Pair { PwSalt = passwordSalt, Ct = ByteString.CopyFrom(output) };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cipherKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static async Task<(BackupRestoreResult? Result, Exception? Error)> TryRestore(ISvrbBackend backend,
        BackupKey backupKey, ByteString nonce, MetadataPb.Types.Pair pair, int position, TimeProvider clock,
        CancellationToken cancellationToken)
    {
        try
        {
            await Delay(position, clock, cancellationToken).ConfigureAwait(false);
            byte[] password = backupKey.DeriveForwardSecrecyPassword(pair.PwSalt.Span);
            byte[] salt;
            try
            {
                salt = await backend.RestoreAsync(password, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(password);
            }
            try
            {
                byte[] token = DecryptToken(backupKey, nonce.Span, pair.Ct.Span, salt);
                var next = new NextBackupPb
                {
                    Restore = new NextBackupPb.Types.Restore
                    {
                        PwSalt = pair.PwSalt,
                        EncSalt = ByteString.CopyFrom(salt),
                    },
                };
                return (new BackupRestoreResult(token, next.ToByteArray()), null);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(salt);
            }
        }
        catch (Exception error)
        {
            return (null, error);
        }
    }

    private static byte[] DecryptToken(BackupKey backupKey, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> salt)
    {
        if (input.Length != SecretSize + TagSize || salt.Length != SecretSize)
            throw new CryptographicException("Invalid backup token ciphertext or encryption salt.");
        var (cipherKey, macKey) = backupKey.DeriveForwardSecrecyEncryptionKey(salt);
        try
        {
            return DecryptRecoveryPayload(cipherKey, macKey, nonce, input);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cipherKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    internal static byte[] EncryptRecoveryPayload(ReadOnlySpan<byte> cipherKey, ReadOnlySpan<byte> macKey,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext)
    {
        byte[] output = new byte[checked(plaintext.Length + TagSize)];
        plaintext.CopyTo(output);
        Span<byte> ciphertext = output.AsSpan(0, plaintext.Length);
        using var ctr = new Aes256Ctr32(cipherKey, nonce, 0);
        ctr.Process(ciphertext);
        Span<byte> tag = stackalloc byte[32];
        ComputeTag(macKey, nonce, ciphertext, tag);
        tag[..TagSize].CopyTo(output.AsSpan(plaintext.Length));
        return output;
    }

    internal static byte[] DecryptRecoveryPayload(ReadOnlySpan<byte> cipherKey, ReadOnlySpan<byte> macKey,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> input)
    {
        if (input.Length < TagSize)
            throw new CryptographicException("Truncated backup recovery ciphertext.");
        ReadOnlySpan<byte> ciphertext = input[..^TagSize];
        Span<byte> tag = stackalloc byte[32];
        ComputeTag(macKey, nonce, ciphertext, tag);
        if (!CryptographicOperations.FixedTimeEquals(tag[..TagSize], input[^TagSize..]))
            throw new CryptographicException("Invalid backup token authentication tag.");
        byte[] plaintext = ciphertext.ToArray();
        using var ctr = new Aes256Ctr32(cipherKey, nonce, 0);
        ctr.Process(plaintext);
        return plaintext;
    }

    private static void ComputeTag(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, Span<byte> output)
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        mac.AppendData(nonce);
        mac.AppendData(ciphertext);
        mac.GetHashAndReset(output);
    }

    private static async Task<Exception?> RemoveOne(ISvrbBackend backend, int index, TimeProvider clock,
        CancellationToken cancellationToken)
    {
        try
        {
            await Delay(index, clock, cancellationToken).ConfigureAwait(false);
            await backend.RemoveAsync(cancellationToken).ConfigureAwait(false);
            return null;
        }
        catch (Exception error)
        {
            return error;
        }
    }

    private static Task Delay(int index, TimeProvider clock, CancellationToken cancellationToken) =>
        Task.Delay(TimeSpan.FromMilliseconds(index * (double)ConnectionDelayMilliseconds), clock, cancellationToken);

    internal static Exception Prioritize(Exception? prior, Exception next) =>
        prior is null || Priority(next) < Priority(prior) ? next : prior;

    private static int Priority(Exception error) => error switch
    {
        SvrbException { Error: SvrbError.InvalidPreviousBackup } => 0,
        SvrbException { Error: SvrbError.InvalidMetadata } => 1,
        AttestationException => 3,
        SvrbException { ResponseStatus: Status.Missing } => 10,
        SvrbException { Error: SvrbError.RestoreFailed } => 9,
        SvrbException => 4,
        CryptographicException => 2,
        SignalUpgradeException { RetryAfterSeconds: not null } => 5,
        WebSocketException => 6,
        SignalUpgradeException => 7,
        TimeoutException => 8,
        _ => 7,
    };

    private static T Parse<T>(MessageParser<T> parser, ReadOnlyMemory<byte> bytes, SvrbError error) where T : IMessage<T>
    {
        try
        {
            return parser.ParseFrom(bytes.Span);
        }
        catch (InvalidProtocolBufferException inner)
        {
            throw new SvrbException(error, inner: inner);
        }
    }
}
