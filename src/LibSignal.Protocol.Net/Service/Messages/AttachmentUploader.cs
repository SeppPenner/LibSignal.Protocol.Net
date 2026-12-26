// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/AttachmentUploader.kt,
// internal/push/http/DigestingRequestBody.kt and internal/push/http/DigestingUploadStream.kt (Signal-Android v8.40.2).
// Resumable upload metadata follows lib/network/src/main/java/org/signal/network/service/CdnService.kt.
// Prepared archive retries follow app/src/main/java/org/thoughtcrime/securesms/linkdevice/LinkDeviceRepository.kt.

#nullable enable

using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Service.Crypto;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Messages;

/// <summary>Requests attachment upload forms and transfers prepared ciphertext to the selected CDN.</summary>
public sealed class AttachmentUploader(SignalWebSocket authenticated, CdnUploads cdn, TimeProvider? timeProvider = null)
{
    private const int TusChunkSize = 8 * 1024 * 1024;
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>Gets a v4 upload form for the encrypted attachment size.</summary>
    public async Task<ChatUploadForm> GetUploadFormAsync(ulong size, CancellationToken cancellationToken = default)
    {
        ChatConnection connection = await authenticated.GetChatConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await connection.GetAttachmentUploadFormAsync(size, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Allocates a resumable upload and returns the metadata to persist before sending its contents.</summary>
    public async Task<ResumableUploadSpec> CreateResumableUploadSpecAsync(ulong ciphertextSize,
        CancellationToken cancellationToken = default)
    {
        var form = await GetUploadFormAsync(ciphertextSize, cancellationToken).ConfigureAwait(false);
        var location = await cdn.CreateAsync(form, cancellationToken: cancellationToken).ConfigureAwait(false);
        return CreateResumeState(form, location, RandomNumberGenerator.GetBytes(64), RandomNumberGenerator.GetBytes(16));
    }

    internal async Task<ChatUploadForm> UploadPreparedArchiveAsync(Stream encrypted, CancellationToken token)
    {
        long length = encrypted.Length;
        encrypted.Position = 0;
        string checksum = Convert.ToBase64String(await SHA256.HashDataAsync(encrypted, token).ConfigureAwait(false));
        ChatUploadForm? form = null;
        Uri? location = null;
        const int attempts = 5;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                form ??= await GetUploadFormAsync((ulong)length, token).ConfigureAwait(false);
                long offset;
                if (location is not null)
                {
                    offset = await cdn.GetOffsetAsync(form.Cdn, location, length, form.Headers, token).ConfigureAwait(false);
                }
                else if (form.Cdn == 3)
                {
                    location = cdn.ResolveLocation(form.Cdn, CdnUploads.GetTusResumeLocation(form));
                    encrypted.Position = 0;
                    offset = await cdn.CreateWithDataAsync(form, encrypted, Math.Min(TusChunkSize, length), length, checksum, token)
                        .ConfigureAwait(false);
                }
                else
                {
                    location = await cdn.CreateAsync(form, checksum, token).ConfigureAwait(false);
                    offset = 0;
                }
                await WriteRemainingAsync(form, location, encrypted, length, offset, null, token).ConfigureAwait(false);
                return form;
            }
            catch (CdnUploadException error) when (attempt < attempts && error.Failure == CdnUploadFailure.InvalidResumeLocation)
            {
                form = null;
                location = null;
            }
            catch (Exception error) when (attempt < attempts && (error is ChatDisconnectedException or ChatResponseException or HttpRequestException ||
                error is CdnUploadException { Failure: CdnUploadFailure.Retryable } ||
                error is ServiceStatusException { StatusCode: >= 500 and <= 599 }))
            {
            }
        }
    }

    /// <summary>Prepares, encrypts and uploads an attachment. The upload digest covers the complete ciphertext.</summary>
    public async Task<(ChatUploadForm Form, long PlaintextSize, AttachmentDigest Digest)> UploadAsync(
        SignalServiceAttachmentStream attachment, ReadOnlyMemory<byte> key, bool incremental = false,
        CancellationToken cancellationToken = default,
        Func<ResumableUploadSpec, CancellationToken, Task>? saveResumeState = null)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, attachment.CancellationToken);
        await using var encrypted = new FileStream(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()),
            FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        using var mac = incremental ? new MemoryStream() : null;
        stop.Token.ThrowIfCancellationRequested();
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        var prepared = AttachmentPreparation.EncryptForUpload(attachment, encrypted, key.Span, mac, iv: iv,
            cancellationToken: stop.Token);
        long length = encrypted.Length;
        ChatUploadForm form = await GetUploadFormAsync((ulong)length, stop.Token).ConfigureAwait(false);
        Uri location = form.Cdn == 3 ? cdn.ResolveLocation(form.Cdn, CdnUploads.GetTusResumeLocation(form)) :
            await cdn.CreateAsync(form, cancellationToken: stop.Token).ConfigureAwait(false);
        if (saveResumeState is not null)
            await SaveResumeStateAsync(form, location, key, iv, saveResumeState, stop.Token).ConfigureAwait(false);

        long offset = 0;
        if (form.Cdn == 3)
        {
            encrypted.Position = 0;
            offset = await cdn.CreateWithDataAsync(form, encrypted, Math.Min(TusChunkSize, length), length,
                Convert.ToBase64String(prepared.Digest.Digest.Span), stop.Token).ConfigureAwait(false);
        }
        await WriteRemainingAsync(form, location, encrypted, length, offset, null, stop.Token).ConfigureAwait(false);
        return (form, prepared.PlaintextSize, prepared.Digest);
    }

    /// <summary>
    /// Starts a resumable upload and encrypts the attachment while sending it. The complete ciphertext
    /// digest is returned after upload. Progress reports the accepted ciphertext offset.
    /// </summary>
    public async Task<(ChatUploadForm Form, long PlaintextSize, AttachmentDigest Digest)> UploadSinglePassAsync(
        SignalServiceAttachmentStream attachment, ReadOnlyMemory<byte> key, bool incremental = false,
        IProgress<long>? progress = null, CancellationToken cancellationToken = default,
        Func<ResumableUploadSpec, CancellationToken, Task>? saveResumeState = null)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        var (form, prepared) = await TransferSinglePassAsync(attachment, key, iv, incremental, UploadAsync, cancellationToken)
            .ConfigureAwait(false);
        return (form, prepared.PlaintextSize, prepared.Digest);

        async Task<ChatUploadForm> UploadAsync(DigestingUploadStream ciphertext, long length, CancellationToken token)
        {
            ChatUploadForm uploadForm = await GetUploadFormAsync((ulong)length, token).ConfigureAwait(false);
            Uri location = uploadForm.Cdn == 3 ? cdn.ResolveLocation(uploadForm.Cdn, CdnUploads.GetTusResumeLocation(uploadForm)) :
                await cdn.CreateAsync(uploadForm, cancellationToken: token).ConfigureAwait(false);
            if (saveResumeState is not null)
                await SaveResumeStateAsync(uploadForm, location, key, iv, saveResumeState, token).ConfigureAwait(false);

            long offset = 0;
            if (uploadForm.Cdn == 3)
            {
                long count = Math.Min(TusChunkSize, length);
                offset = await cdn.CreateWithDataAsync(uploadForm, ciphertext, count, length, cancellationToken: token)
                    .ConfigureAwait(false);
                EnsureChunkAccepted(offset, count);
                progress?.Report(offset);
            }

            await WriteRemainingSinglePassAsync(uploadForm, location, ciphertext, length, offset, progress, token)
                .ConfigureAwait(false);
            return uploadForm;
        }
    }

    /// <summary>
    /// Re-encrypts the original attachment in one pass, hashes the prefix already accepted by the CDN,
    /// and sends the remaining ciphertext. Progress reports the accepted ciphertext offset.
    /// </summary>
    public async Task<(long PlaintextSize, AttachmentDigest Digest)> ResumeSinglePassAsync(ResumableUploadSpec spec,
        SignalServiceAttachmentStream attachment, bool incremental = false, IProgress<long>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ValidateResumeState(spec);
        var location = new Uri(spec.ResumeLocation, UriKind.Absolute);
        var form = new ChatUploadForm(spec.CdnNumber, spec.CdnKey, spec.Headers, location);
        var (_, prepared) = await TransferSinglePassAsync(attachment, spec.AttachmentKey.Memory, spec.AttachmentIv.Memory,
            incremental, ResumeAsync, cancellationToken).ConfigureAwait(false);
        return prepared;

        async Task<ChatUploadForm> ResumeAsync(DigestingUploadStream ciphertext, long length, CancellationToken token)
        {
            long offset = await cdn.GetOffsetAsync(form.Cdn, location, length, form.Headers, token).ConfigureAwait(false);
            await ciphertext.SkipToAsync(offset, token).ConfigureAwait(false);
            await WriteRemainingSinglePassAsync(form, location, ciphertext, length, offset, progress, token).ConfigureAwait(false);
            return form;
        }
    }

    /// <summary>Restores a saved upload using the original attachment, key, and IV.</summary>
    public async Task<(long PlaintextSize, AttachmentDigest Digest)> ResumeAsync(ResumableUploadSpec spec,
        SignalServiceAttachmentStream attachment, bool incremental = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        ValidateResumeState(spec);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(attachment.CancellationToken, cancellationToken);
        await using var encrypted = new FileStream(Path.Combine(Path.GetTempPath(), Path.GetRandomFileName()),
            FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        using var mac = incremental ? new MemoryStream() : null;
        stop.Token.ThrowIfCancellationRequested();
        var prepared = AttachmentPreparation.EncryptForUpload(attachment, encrypted, spec.AttachmentKey.Span, mac,
            iv: spec.AttachmentIv.Span, cancellationToken: stop.Token);
        var location = new Uri(spec.ResumeLocation, UriKind.Absolute);
        await ResumeAsync(new ChatUploadForm(spec.CdnNumber, spec.CdnKey, spec.Headers, location), location, encrypted,
            cancellationToken: stop.Token).ConfigureAwait(false);
        return prepared;
    }

    /// <summary>Resumes an upload from a seekable stream containing the same complete ciphertext.</summary>
    public async Task ResumeAsync(ChatUploadForm form, Uri location, Stream ciphertext, IProgress<long>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        if (!ciphertext.CanSeek || !ciphertext.CanRead)
            throw new ArgumentException("Expected readable, seekable ciphertext.", nameof(ciphertext));
        long length = ciphertext.Length;
        long offset = await cdn.GetOffsetAsync(form.Cdn, location, length, form.Headers, cancellationToken).ConfigureAwait(false);
        await WriteRemainingAsync(form, location, ciphertext, length, offset, progress, cancellationToken).ConfigureAwait(false);
    }

    private void ValidateResumeState(ResumableUploadSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (spec.ExpirationTimestamp < (ulong)clock.GetUtcNow().ToUnixTimeMilliseconds())
            throw new InvalidOperationException("The saved attachment upload has expired.");
    }

    private Task SaveResumeStateAsync(ChatUploadForm form, Uri location, ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> iv,
        Func<ResumableUploadSpec, CancellationToken, Task> saveResumeState, CancellationToken token) =>
        saveResumeState(CreateResumeState(form, location, key, iv), token);

    private ResumableUploadSpec CreateResumeState(ChatUploadForm form, Uri location, ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> iv)
    {
        ulong expires = checked((ulong)clock.GetUtcNow().AddDays(7).ToUnixTimeMilliseconds());
        return new(ByteString.CopyFrom(key.Span), ByteString.CopyFrom(iv.Span), form.Key, form.Cdn,
            location.AbsoluteUri, expires, form.Headers);
    }

    private static async Task<(ChatUploadForm Form, (long PlaintextSize, AttachmentDigest Digest) Prepared)> TransferSinglePassAsync(
        SignalServiceAttachmentStream attachment, ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> iv, bool incremental,
        Func<DigestingUploadStream, long, CancellationToken, Task<ChatUploadForm>> transfer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attachment);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, attachment.CancellationToken);
        stop.Token.ThrowIfCancellationRequested();
        using var ciphertext = new DigestingUploadStream(stop.Token);
        var ready = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
        var encrypt = Task.Run(() =>
        {
            using var mac = incremental ? new MemoryStream() : null;
            try
            {
                var result = AttachmentPreparation.EncryptForUpload(attachment, ciphertext, key.Span, mac, null, iv.Span,
                    length => ready.TrySetResult(length), stop.Token);
                ciphertext.Complete();
                return result;
            }
            catch (Exception error)
            {
                ready.TrySetException(error);
                ciphertext.Complete(error);
                throw;
            }
        });

        try
        {
            long length = await ready.Task.ConfigureAwait(false);
            var form = await transfer(ciphertext, length, stop.Token).ConfigureAwait(false);
            byte[] extra = new byte[1];
            if (ciphertext.Position != length || await ciphertext.ReadAsync(extra, stop.Token).ConfigureAwait(false) != 0)
                throw new IOException("The ciphertext stream did not match the advertised length.");

            return (form, await encrypt.ConfigureAwait(false));
        }
        catch
        {
            await stop.CancelAsync().ConfigureAwait(false);
            try
            {
                await encrypt.ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Preserve the error that ended the transfer.
            }
            throw;
        }
    }

    private async Task WriteRemainingSinglePassAsync(ChatUploadForm form, Uri location, DigestingUploadStream ciphertext,
        long length, long offset, IProgress<long>? progress, CancellationToken token)
    {
        while (offset < length)
        {
            long count = form.Cdn == 3 ? Math.Min(length - offset, TusChunkSize) : length - offset;
            long next = await cdn.WriteAsync(form.Cdn, location, ciphertext, offset, count, length, form.Headers, token)
                .ConfigureAwait(false);
            EnsureChunkAccepted(next, offset + count);
            offset = next;
            progress?.Report(offset);
        }
    }

    private static void EnsureChunkAccepted(long received, long expected)
    {
        if (received != expected)
            throw new IOException("The CDN acknowledged only part of the one-shot chunk. Resume from its persisted offset.");
    }

    private async Task WriteRemainingAsync(ChatUploadForm form, Uri location, Stream ciphertext, long length, long offset,
        IProgress<long>? progress, CancellationToken cancellationToken)
    {
        while (offset < length)
        {
            ciphertext.Position = offset;
            long count = form.Cdn == 3 ? Math.Min(length - offset, TusChunkSize) : length - offset;
            long next = await cdn.WriteAsync(form.Cdn, location, ciphertext, offset, count, length, form.Headers,
                cancellationToken).ConfigureAwait(false);
            if (next == offset)
                throw new IOException("The CDN accepted no additional ciphertext.");
            offset = next;
            progress?.Report(offset);
        }
    }
}
