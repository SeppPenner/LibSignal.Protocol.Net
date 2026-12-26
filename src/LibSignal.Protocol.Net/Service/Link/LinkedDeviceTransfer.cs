// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/linkdevice/LinkDeviceRepository.kt,
// backup/v2/BackupRepository.kt and core/util-jvm/src/main/java/org/signal/core/models/backup/MessageBackupKey.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.MessageBackup;
using LibSignal.Net;
using LibSignal.Service.Messages;
using BackupValidation = LibSignal.MessageBackup.MessageBackup;

namespace LibSignal.Service.Link;

/// <summary>Exchanges authenticated backup containers between a primary and a newly linked device.</summary>
public sealed class LinkedDeviceTransfer(LinkDeviceApi devices, AttachmentUploader uploader, PushServiceSocket socket,
    TimeProvider? timeProvider = null)
{
    private const int MaximumArchiveSize = 1_000_000_000;
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Generates the ephemeral backup key to send in the provision message.</summary>
    public static BackupKey GenerateArchiveKey() => new(RandomNumberGenerator.GetBytes(32));

    /// <summary>Waits for the secondary to confirm registration within the requested time.</summary>
    public Task<WaitForLinkedDeviceResponse?> WaitForDeviceAsync(string token, TimeSpan maximumWait,
        CancellationToken cancellationToken = default) =>
        PollAsync((seconds, cancel) => devices.WaitForLinkedDeviceAsync(token, seconds, cancel), maximumWait, cancellationToken);

    /// <summary>Waits for the primary's published archive location or transfer decision.</summary>
    public Task<TransferArchiveResponse?> WaitForArchiveAsync(TimeSpan maximumWait, CancellationToken cancellationToken = default) =>
        PollAsync(devices.WaitForPrimaryDeviceAsync, maximumWait, cancellationToken);

    /// <summary>Validates and uploads an archive built from the caller's length-delimited backup frames.</summary>
    public async Task<ChatUploadForm> PublishArchiveAsync(DeviceId destination, uint registrationId, Aci account,
        BackupKey ephemeralKey, Stream frames, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var key = Derive(ephemeralKey, account);
        byte[] container = BackupContainer.Encrypt(frames, key);
        if (container.Length > MaximumArchiveSize)
            throw new InvalidDataException("The linked-device archive exceeds the download size limit.");
        Validate(container, key);
        using var encrypted = new MemoryStream(container, writable: false);
        var form = await uploader.UploadPreparedArchiveAsync(encrypted, cancellationToken).ConfigureAwait(false);
        await PublishAsync(token => devices.SetTransferArchiveAsync(destination, registrationId, form.Cdn, form.Key, token),
            cancellationToken).ConfigureAwait(false);
        return form;
    }

    /// <summary>Reports that the linked device should retry linking or continue without syncing an archive.</summary>
    public Task ReportArchiveErrorAsync(DeviceId destination, uint registrationId, bool relink,
        CancellationToken cancellationToken = default) =>
        PublishAsync(token => devices.SetTransferArchiveErrorAsync(destination, registrationId, relink, token), cancellationToken);

    private static async Task PublishAsync(Func<CancellationToken, Task> publish, CancellationToken token)
    {
        const int attempts = 5;
        for (int attempt = 1; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                await publish(token).ConfigureAwait(false);
                return;
            }
            catch (Exception error) when (attempt < attempts && IsNetworkError(error))
            {
            }
        }
    }

    private static bool IsNetworkError(Exception error) => error is not (ServiceStatusException or MalformedServiceResponseException) &&
        error is IOException or HttpRequestException or WebSocketException or TimeoutException;

    /// <summary>Downloads and validates the transfer archive and opens its length-delimited frame stream.</summary>
    public async Task<Stream> OpenArchiveAsync(TransferArchiveResponse archive, Aci account, BackupKey ephemeralKey,
        IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        if (archive is not { Cdn: { } cdn, Key: { Length: > 0 } name, Error: null })
            throw new ArgumentException("Expected a published archive location.", nameof(archive));
        var key = Derive(ephemeralKey, account);
        var encrypted = BackupContainer.CreateTemporarySnapshot();
        try
        {
            await socket.DownloadAttachmentAsync(cdn, new SignalServiceAttachmentRemoteId.V4(name), encrypted,
                MaximumArchiveSize, progress: progress, cancellationToken: cancellationToken).ConfigureAwait(false);
            encrypted.Position = 0;
            var result = BackupValidation.Validate(encrypted, key, BackupPurpose.DeviceTransfer);
            if (result.Error is { } error)
                throw error;
            encrypted.Position = 0;
        }
        catch
        {
            await encrypted.DisposeAsync().ConfigureAwait(false);
            throw;
        }
        return BackupContainer.OpenSnapshot(encrypted, key);
    }

    private static MessageBackupKey Derive(BackupKey key, Aci account) => MessageBackupKey.Derive(key, key.DeriveBackupId(account));

    private static void Validate(ReadOnlySpan<byte> container, MessageBackupKey key)
    {
        var result = BackupValidation.Validate(container, key, BackupPurpose.DeviceTransfer);
        if (result.Error is { } error)
            throw error;
    }

    private async Task<T?> PollAsync<T>(Func<int, CancellationToken, Task<T>> poll, TimeSpan maximumWait, CancellationToken token)
        where T : class
    {
        long start = clock.GetTimestamp();
        TimeSpan remaining = maximumWait;
        while (remaining > TimeSpan.Zero)
        {
            token.ThrowIfCancellationRequested();
            TimeSpan delay = TimeSpan.FromSeconds(5);
            try
            {
                int seconds = (int)Math.Clamp(Math.Ceiling(remaining.TotalSeconds), 1, 60);
                return await poll(seconds, token).ConfigureAwait(false);
            }
            catch (ServiceStatusException error) when (error.StatusCode == 400)
            {
                return null;
            }
            catch (ServiceStatusException error) when (error.StatusCode == 429 && error.RetryAfterSeconds is not null)
            {
                delay = TimeSpan.FromSeconds(Math.Min(error.RetryAfterSeconds.Value, maximumWait.TotalSeconds));
            }
            catch (Exception error) when (error is ServiceStatusException || IsNetworkError(error))
            {
            }

            remaining = maximumWait - clock.GetElapsedTime(start);
            if (remaining > TimeSpan.Zero)
                await Task.Delay(delay < remaining ? delay : remaining, clock, token).ConfigureAwait(false);
            remaining = maximumWait - clock.GetElapsedTime(start);
        }
        token.ThrowIfCancellationRequested();
        return null;
    }
}
