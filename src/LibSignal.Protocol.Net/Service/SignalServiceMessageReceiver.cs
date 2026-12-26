// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/SignalServiceMessageReceiver.java,
// api/crypto/SignalServiceCipher.java, src/main/protowire/MessageProcessing.proto and
// app/src/main/java/org/thoughtcrime/securesms/messages/MessageDecryptor.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto;
using LibSignal.Service.Proto.Processing;
using LibSignal.Service.Proto.Stickers;
using LibSignal.ZkGroup;
using EnvelopeMetadata = LibSignal.Service.Crypto.EnvelopeMetadata;
using RetryReceipt = LibSignal.Protocol.DecryptionErrorMessage;

namespace LibSignal.Service;

/// <summary>Account maintenance requested after a message could not be decrypted.</summary>
public enum MessageDecryptionFollowUp
{
    /// <summary>Force a phone identity prekey rotation.</summary>
    RotatePniPreKeys,
    /// <summary>Schedule a session reset for the authenticated sender device in the result.</summary>
    ResetLinkedDeviceSession
}

/// <summary>The outcome of processing a delivered service envelope.</summary>
public abstract record ReceivedServiceMessage
{
    private ReceivedServiceMessage() { }

    /// <summary>An envelope with no encrypted content, such as a server delivery receipt.</summary>
    /// <param name="Envelope">The received envelope.</param>
    public sealed record Empty(Envelope Envelope) : ReceivedServiceMessage;

    /// <summary>An authenticated and validated message.</summary>
    /// <param name="Message">The complete envelope and decrypted bytes for local processing.</param>
    /// <param name="Content">The decoded message.</param>
    /// <param name="Metadata">The authenticated metadata and delivery timestamps.</param>
    /// <param name="DecryptionError">The retry receipt carried inside the message, if present.</param>
    public sealed record Success(CompleteMessage Message, Content Content, SignalServiceMetadata Metadata,
        RetryReceipt? DecryptionError) : ReceivedServiceMessage;

    /// <summary>An envelope or decrypted message that violates validation rules or requires a newer client.</summary>
    /// <param name="Validation">The validator's result.</param>
    public sealed record Invalid(EnvelopeContentValidator.Result Validation) : ReceivedServiceMessage;

    /// <summary>A protocol failure during message decryption.</summary>
    /// <param name="Error">The decryption failure.</param>
    /// <param name="Metadata">Authenticated sender information, when available.</param>
    /// <param name="Hint">The hint describing the original sender's resend expectations.</param>
    /// <param name="RetryReceipt">A retry receipt the app can elect to send to this device.</param>
    public sealed record Undecryptable(SignalProtocolException Error, EnvelopeMetadata? Metadata,
        ContentHint Hint, RetryReceipt? RetryReceipt) : ReceivedServiceMessage
    {
        /// <summary>Account maintenance to schedule instead of sending a retry receipt, when indicated.</summary>
        public MessageDecryptionFollowUp? FollowUp { get; init; }
    }
}

/// <summary>Processes chat envelopes and retrieves their associated CDN content.</summary>
public sealed class SignalServiceMessageReceiver(ISignalServiceDataStore stores, DeviceId device,
    IReadOnlyList<PublicKey> trustRoots, PushServiceSocket? socket = null, string? localE164 = null,
    ISignalSessionLock? sessionLock = null)
{
    private const long MaximumBackupSize = 1_000_000_000;

    /// <summary>Decrypts, validates and processes sender-key state for a service envelope.</summary>
    public async Task<ReceivedServiceMessage> ReceiveAsync(Envelope envelope, ulong serverDeliveredTimestamp,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        var target = ServiceIdentifiers.Parse(envelope.DestinationServiceId, envelope.DestinationServiceIdBinary.Span);
        var local = stores.Aci.ToServiceId();
        if (target is not { } destination || (destination != local && destination != stores.Pni?.ToServiceId()))
            return Invalid("Invalid envelope destination.");

        bool hasSource = envelope.HasSourceServiceId || envelope.HasSourceServiceIdBinary;
        var source = ServiceIdentifiers.Parse(envelope.SourceServiceId, envelope.SourceServiceIdBinary.Span);
        if (destination.Kind == ServiceIdKind.Pni && !hasSource)
            return Invalid("The phone identity requires an identified sender.");
        if (source is { Kind: ServiceIdKind.Pni } && envelope.Type != Envelope.Types.Type.ServerDeliveryReceipt)
            return Invalid("A phone identity may only send a server delivery receipt.");
        if (!envelope.HasContent)
            return new ReceivedServiceMessage.Empty(envelope.Clone());
        if (envelope.Type is not (Envelope.Types.Type.UnidentifiedSender or Envelope.Types.Type.DoubleRatchet or
            Envelope.Types.Type.PrekeyMessage or Envelope.Types.Type.PlaintextContent))
            return Invalid("Unexpected service envelope type.");
        if (envelope.Type != Envelope.Types.Type.UnidentifiedSender &&
            (source is null || source.Value.Uuid == Guid.Empty || envelope.SourceDeviceId is < 1 or > 127))
            return Invalid("The identified envelope is missing a valid source address.");

        var account = stores.Get(destination);
        var gate = sessionLock ?? SignalSessionLock.ForStore(account);
        var cipher = new SignalServiceCipher(destination, device, account, trustRoots, localE164: localE164,
            resetSenderKeySharedWith: address => account.ClearSenderKeySharedWithAsync([address]), sessionLock: gate);
        using var lease = await gate.AcquireAsync(cancellationToken).ConfigureAwait(false);
        EnvelopeMetadata? metadata = null;
        ContentHint hint = ContentHint.Default;
        ByteString? originalCiphertext = null;
        SignalServiceCipherResult? decrypted;
        try
        {
            decrypted = await cipher.DecryptLockedAsync(envelope, (sender, bytes, contentHint) =>
                (metadata, originalCiphertext, hint) = (sender, bytes, contentHint)).ConfigureAwait(false);
        }
        catch (SignalProtocolException error)
        {
            if (destination.Kind == ServiceIdKind.Pni || metadata?.SourceServiceId == local)
            {
                MessageDecryptionFollowUp? followUp = null;
                if (IsRetryableDecryptionError(error))
                {
                    if (destination.Kind == ServiceIdKind.Pni && envelope.Type == Envelope.Types.Type.PrekeyMessage)
                        followUp = MessageDecryptionFollowUp.RotatePniPreKeys;
                    else if (destination == local && metadata?.SourceServiceId == local)
                        followUp = MessageDecryptionFollowUp.ResetLinkedDeviceSession;
                }
                return new ReceivedServiceMessage.Undecryptable(error, metadata, hint, null) { FollowUp = followUp };
            }

            return new ReceivedServiceMessage.Undecryptable(error, metadata, hint,
                CreateRetryReceipt(error, metadata, originalCiphertext, envelope.ClientTimestamp));
        }
        catch (IOException)
        {
            return Invalid("Invalid envelope content.");
        }

        if (decrypted is null)
            return new ReceivedServiceMessage.Empty(envelope.Clone());
        var authenticatedEnvelope = envelope.Clone();
        authenticatedEnvelope.SourceServiceIdBinary = ByteString.CopyFrom(decrypted.Metadata.SourceServiceId.ToBinary());
        authenticatedEnvelope.SourceDeviceId = decrypted.Metadata.SourceDeviceId.Value;
        var content = decrypted.Content;
        var validation = EnvelopeContentValidator.Validate(authenticatedEnvelope, content, stores.Aci, decrypted.Metadata.CiphertextMessageType);
        if (validation is not EnvelopeContentValidator.Result.Valid)
            return new ReceivedServiceMessage.Invalid(validation);

        if (content.HasSenderKeyDistributionMessage)
        {
            var remote = decrypted.Metadata.SourceServiceId.ToProtocolAddress(decrypted.Metadata.SourceDeviceId);
            var aciStore = stores.AciStore;
            var aciGate = sessionLock ?? SignalSessionLock.ForStore(aciStore);
            using var aciLease = ReferenceEquals(gate, aciGate) ? null :
                await aciGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            await new SignalGroupSessionBuilder(aciStore).ProcessAsync(remote,
                SenderKeyDistributionMessage.Deserialize(content.SenderKeyDistributionMessage.Span)).ConfigureAwait(false);
        }

        var complete = new CompleteMessage
        {
            Envelope = authenticatedEnvelope.ToByteString(),
            Content = content.ToByteString(),
            Metadata = decrypted.Metadata.ToProto(),
            ServerDeliveredTimestamp = checked((long)serverDeliveredTimestamp)
        };
        return new ReceivedServiceMessage.Success(complete, content,
            SignalServiceMetadata.FromEnvelope(authenticatedEnvelope, decrypted.Metadata, serverDeliveredTimestamp),
            content.HasDecryptionErrorMessage ? RetryReceipt.Deserialize(content.DecryptionErrorMessage.Span) : null);
    }

    /// <summary>Processes a parsed chat delivery while leaving acknowledgement to its original delivery callback.</summary>
    public Task<ReceivedServiceMessage> ReceiveAsync(EnvelopeResponse.Parsed response,
        CancellationToken cancellationToken = default) =>
        ReceiveAsync(response.Envelope, response.Delivery.Timestamp, cancellationToken);

    /// <summary>Downloads or resumes an attachment, checks its integrity and returns an owned plaintext stream.</summary>
    public async Task<Stream> RetrieveAttachmentAsync(SignalServiceAttachmentPointer pointer, string destination,
        long maximumSize, AttachmentCipherInputStream.IntegrityCheck integrity, IProgress<long>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var key = pointer.Key ?? throw new InvalidDataException("Missing attachment key.");
        await DownloadAttachmentAsync(pointer.CdnNumber, pointer.RemoteId, destination, maximumSize, null, progress, cancellationToken)
            .ConfigureAwait(false);
        return AttachmentCipherInputStream.CreateForAttachment(destination, pointer.Size ?? 0, key.Span, integrity,
            pointer.IncrementalDigest is { } incremental ? incremental.Span : default,
            checked((int)(pointer.IncrementalMacChunkSize ?? 0)));
    }

    /// <summary>Downloads or resumes archived media and authenticates both encryption layers.</summary>
    public async Task<Stream> RetrieveArchivedAttachmentAsync(SignalServiceAttachmentPointer pointer, string destination,
        long maximumSize, ReadOnlyMemory<byte> archiveKey, ReadOnlyMemory<byte> plaintextHash,
        IReadOnlyDictionary<string, string> headers, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        var key = pointer.Key ?? throw new InvalidDataException("Missing attachment key.");
        await DownloadAttachmentAsync(pointer.CdnNumber, pointer.RemoteId, destination, maximumSize, headers, progress, cancellationToken)
            .ConfigureAwait(false);
        long length = pointer.Size ?? 0;
        long ciphertextLength = length == 0 ? 0 : AttachmentCipherStreamUtil.GetCiphertextLength(PaddingInputStream.GetPaddedSize(length));
        var encrypted = File.OpenRead(destination);
        try
        {
            return AttachmentCipherInputStream.CreateForArchivedMedia(encrypted, encrypted.Length, archiveKey.Span,
                ciphertextLength, length, key.Span, plaintextHash.Span);
        }
        catch
        {
            encrypted.Dispose();
            throw;
        }
    }

    /// <summary>Downloads or resumes an archived thumbnail and authenticates both encryption layers.</summary>
    public async Task<Stream> RetrieveArchivedThumbnailAsync(SignalServiceAttachmentPointer pointer, string destination,
        long maximumSize, ReadOnlyMemory<byte> archiveKey, IReadOnlyDictionary<string, string> headers,
        IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        var key = pointer.Key ?? throw new InvalidDataException("Missing attachment key.");
        await DownloadAttachmentAsync(pointer.CdnNumber, pointer.RemoteId, destination, maximumSize, headers, progress, cancellationToken)
            .ConfigureAwait(false);
        var encrypted = File.OpenRead(destination);
        try
        {
            return AttachmentCipherInputStream.CreateForArchivedThumbnail(encrypted, encrypted.Length, archiveKey.Span, key.Span);
        }
        catch
        {
            encrypted.Dispose();
            throw;
        }
    }

    /// <summary>Downloads and decrypts a versioned profile avatar.</summary>
    public async Task<Stream> RetrieveProfileAvatarAsync(string path, string destination, ProfileKey key, long maximumSize,
        CancellationToken cancellationToken = default)
    {
        await RetrieveGroupAvatarAsync(path, destination, maximumSize, cancellationToken).ConfigureAwait(false);
        return new ProfileCipherInputStream(File.OpenRead(destination), key);
    }

    /// <summary>Downloads a group avatar for decryption with the group's secret parameters.</summary>
    public async Task RetrieveGroupAvatarAsync(string path, string destination, long maximumSize,
        CancellationToken cancellationToken = default)
    {
        await using var target = OpenDownload(destination);
        await RequireSocket().DownloadProfileAvatarAsync(path, target, maximumSize, target.Length, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Downloads an archived message backup, optionally resuming the destination file.</summary>
    public async Task RetrieveBackupAsync(uint cdn, string path, IReadOnlyDictionary<string, string> headers,
        string destination, IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        await using var target = OpenDownload(destination);
        await RequireSocket().DownloadBackupAsync(cdn, path, headers, target, MaximumBackupSize, target.Length,
            progress, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Downloads the forward-secrecy metadata for an archived backup.</summary>
    public Task<byte[]> RetrieveBackupForwardSecrecyMetadataAsync(uint cdn, string path, IReadOnlyDictionary<string, string> headers,
        int maximumSize, CancellationToken cancellationToken = default) =>
        RequireSocket().DownloadBackupForwardSecrecyMetadataAsync(cdn, path, headers, maximumSize, cancellationToken);

    /// <summary>Downloads the backup prepared by a primary device for link and sync.</summary>
    public Task RetrieveLinkAndSyncBackupAsync(uint cdn, string key, string destination, IProgress<long>? progress = null,
        CancellationToken cancellationToken = default) =>
        DownloadAttachmentAsync(cdn, new SignalServiceAttachmentRemoteId.V4(key), destination, MaximumBackupSize,
            null, progress, cancellationToken);

    /// <summary>Gets the last-modified time of a CDN object.</summary>
    public Task<DateTimeOffset> GetLastModifiedAsync(uint cdn, string path, IReadOnlyDictionary<string, string>? headers = null,
        CancellationToken cancellationToken = default) =>
        RequireSocket().GetLastModifiedAsync(cdn, path, headers, cancellationToken);

    /// <summary>Downloads and decrypts a sticker from its pack.</summary>
    public async Task<Stream> RetrieveStickerAsync(ReadOnlyMemory<byte> packId, ReadOnlyMemory<byte> packKey, uint stickerId,
        CancellationToken cancellationToken = default)
    {
        byte[] ciphertext = await RequireSocket().DownloadStickerAsync(packId, stickerId, cancellationToken).ConfigureAwait(false);
        return AttachmentCipherInputStream.CreateForStickerData(ciphertext, packKey.Span);
    }

    /// <summary>Downloads, decrypts and parses a sticker pack manifest.</summary>
    public async Task<SignalServiceStickerManifest> RetrieveStickerManifestAsync(ReadOnlyMemory<byte> packId,
        ReadOnlyMemory<byte> packKey, CancellationToken cancellationToken = default)
    {
        byte[] ciphertext = await RequireSocket().DownloadStickerManifestAsync(packId, cancellationToken).ConfigureAwait(false);
        using var plaintext = AttachmentCipherInputStream.CreateForStickerData(ciphertext, packKey.Span);
        return SignalServiceStickerManifest.FromProto(Pack.Parser.ParseFrom(plaintext));
    }

    private static ReceivedServiceMessage.Invalid Invalid(string reason) =>
        new(new EnvelopeContentValidator.Result.Invalid(reason));

    private static bool IsRetryableDecryptionError(SignalProtocolException error) => error.Error is
        SignalProtocolError.SessionNotFound or SignalProtocolError.InvalidMessage or SignalProtocolError.InvalidSessionStructure or
        SignalProtocolError.NoSenderKeyState or SignalProtocolError.InvalidPreKeyId or SignalProtocolError.InvalidSignedPreKeyId or
        SignalProtocolError.InvalidKyberPreKeyId;

    private static RetryReceipt? CreateRetryReceipt(SignalProtocolException error, EnvelopeMetadata? metadata,
        ByteString? ciphertext, ulong timestamp)
    {
        if (metadata is null || ciphertext is null || metadata.CiphertextMessageType == CiphertextMessageType.Plaintext ||
            !IsRetryableDecryptionError(error))
            return null;
        try
        {
            return RetryReceipt.ForOriginal(ciphertext.Span, metadata.CiphertextMessageType,
                new Timestamp(timestamp), (uint)metadata.SourceDeviceId.Value);
        }
        catch (SignalProtocolException)
        {
            return null;
        }
    }

    private async Task DownloadAttachmentAsync(uint cdn, SignalServiceAttachmentRemoteId remoteId, string destination,
        long maximumSize, IReadOnlyDictionary<string, string>? headers, IProgress<long>? progress, CancellationToken token)
    {
        await using var target = OpenDownload(destination);
        await RequireSocket().DownloadAttachmentAsync(cdn, remoteId, target, maximumSize, target.Length,
            headers, progress, token).ConfigureAwait(false);
    }

    private PushServiceSocket RequireSocket() => socket ?? throw new InvalidOperationException("A CDN transport is required.");

    private static FileStream OpenDownload(string path) => new(path, FileMode.OpenOrCreate, FileAccess.ReadWrite,
        FileShare.None, 64 * 1024, FileOptions.Asynchronous);
}
