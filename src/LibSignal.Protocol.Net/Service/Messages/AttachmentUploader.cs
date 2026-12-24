// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/AttachmentUploader.kt,
// internal/push/http/DigestingRequestBody.kt and internal/push/http/DigestingUploadStream.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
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
        Uri location = form.Cdn == 3 ? CdnUploads.GetTusResumeLocation(form) :
            await cdn.CreateAsync(form, cancellationToken: stop.Token).ConfigureAwait(false);
        if (saveResumeState is not null)
        {
            ulong expires = checked((ulong)clock.GetUtcNow().AddDays(7).ToUnixTimeMilliseconds());
            await saveResumeState(new ResumableUploadSpec(ByteString.CopyFrom(key.Span), ByteString.CopyFrom(iv),
                form.Key, form.Cdn, location.AbsoluteUri, expires, form.Headers), stop.Token).ConfigureAwait(false);
        }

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

    /// <summary>Restores a saved upload using the original attachment, key, and IV.</summary>
    public async Task<(long PlaintextSize, AttachmentDigest Digest)> ResumeAsync(ResumableUploadSpec spec,
        SignalServiceAttachmentStream attachment, bool incremental = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(attachment);
        if (spec.ExpirationTimestamp < (ulong)clock.GetUtcNow().ToUnixTimeMilliseconds())
            throw new InvalidOperationException("The saved attachment upload has expired.");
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
