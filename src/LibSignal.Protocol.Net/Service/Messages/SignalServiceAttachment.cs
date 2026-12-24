// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/SignalServiceAttachment.kt,
// SignalServiceAttachmentStream.kt, SignalServiceAttachmentPointer.kt, SignalServiceAttachmentRemoteId.kt
// and api/util/AttachmentPointerUtil.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Globalization;
using System.IO;
using System.Threading;
using Google.Protobuf;
using LibSignal.Service.Proto;

namespace LibSignal.Service.Messages;

/// <summary>Metadata shared by local and uploaded attachments.</summary>
public abstract class SignalServiceAttachment
{
    /// <summary>The declared media type.</summary>
    public string? ContentType { get; init; }

    /// <summary>The original file name, if supplied.</summary>
    public string? FileName { get; init; }

    /// <summary>The inline thumbnail bytes, if supplied.</summary>
    public ByteString? Preview { get; init; }

    /// <summary>The width in pixels, if supplied.</summary>
    public uint? Width { get; init; }

    /// <summary>The height in pixels, if supplied.</summary>
    public uint? Height { get; init; }

    /// <summary>The optional attachment caption.</summary>
    public string? Caption { get; init; }

    /// <summary>The optional image placeholder hash.</summary>
    public string? BlurHash { get; init; }

    /// <summary>The cross-client attachment identifier.</summary>
    public Guid? Uuid { get; init; }

    /// <summary>The upload time in Unix epoch milliseconds, if supplied.</summary>
    public ulong? UploadTimestamp { get; init; }

    /// <summary>The attachment flags, including any unrecognized flag bits.</summary>
    public uint? Flags { get; init; }

    /// <summary>Whether the attachment is a voice note.</summary>
    public bool IsVoiceNote => HasFlag(AttachmentPointer.Types.Flags.VoiceMessage);

    /// <summary>Whether to display the attachment without a border.</summary>
    public bool IsBorderless => HasFlag(AttachmentPointer.Types.Flags.Borderless);

    /// <summary>Whether the attachment is sent as a GIF.</summary>
    public bool IsGif => HasFlag(AttachmentPointer.Types.Flags.Gif);

    private bool HasFlag(AttachmentPointer.Types.Flags flag) => (Flags.GetValueOrDefault() & (uint)flag) != 0;
}

/// <summary>A local attachment with a readable payload and its known byte length.</summary>
public sealed class SignalServiceAttachmentStream : SignalServiceAttachment, IDisposable
{
    /// <summary>Creates a local attachment, with ownership of the stream by default.</summary>
    public SignalServiceAttachmentStream(Stream input, long length, string contentType, bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentException.ThrowIfNullOrEmpty(contentType);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        if (!input.CanRead)
            throw new ArgumentException("Expected a readable attachment stream.", nameof(input));
        Input = input;
        Length = length;
        ContentType = contentType;
        this.leaveOpen = leaveOpen;
    }

    private readonly bool leaveOpen;

    /// <summary>The attachment source stream.</summary>
    public Stream Input { get; }

    /// <summary>The attachment source length.</summary>
    public long Length { get; }

    /// <summary>Whether the video has metadata preceding the media data.</summary>
    public bool IsFastStart { get; init; }

    /// <summary>The optional hash reported for an audio attachment.</summary>
    public string? AudioHash { get; init; }

    /// <summary>Receives the number of bytes processed during upload.</summary>
    public IProgress<long>? Progress { get; init; }

    /// <summary>Signals cancellation of processing or upload.</summary>
    public CancellationToken CancellationToken { get; init; }

    /// <summary>The saved upload metadata, if this attachment has an existing upload session.</summary>
    public ResumableUploadSpec? ResumableUpload { get; init; }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (!leaveOpen)
            Input.Dispose();
    }
}

/// <summary>Identifies the remote payload of an uploaded attachment.</summary>
public abstract record SignalServiceAttachmentRemoteId
{
    private SignalServiceAttachmentRemoteId() { }

    /// <summary>A numeric identifier used by the legacy attachment CDN.</summary>
    /// <param name="CdnId">The numeric CDN identifier.</param>
    public sealed record V2(ulong CdnId) : SignalServiceAttachmentRemoteId
    {
        /// <inheritdoc/>
        public override string ToString() => CdnId.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>An opaque identifier used by current attachment CDNs.</summary>
    /// <param name="CdnKey">The opaque CDN key.</param>
    public sealed record V4(string CdnKey) : SignalServiceAttachmentRemoteId
    {
        /// <inheritdoc/>
        public override string ToString() => CdnKey;
    }

    /// <summary>An attachment archived to the backup CDN.</summary>
    /// <param name="MediaCdnPath">The location on the backup CDN.</param>
    /// <param name="MediaId">The backup media identifier.</param>
    public sealed record Backup(string MediaCdnPath, string MediaId) : SignalServiceAttachmentRemoteId
    {
        /// <inheritdoc/>
        public override string ToString() => MediaId;
    }

    /// <summary>An S3-backed attachment with no CDN identifier.</summary>
    public sealed record S3 : SignalServiceAttachmentRemoteId
    {
        /// <inheritdoc/>
        public override string ToString() => string.Empty;
    }

    /// <summary>Parses legacy numeric identifiers and modern opaque keys.</summary>
    public static SignalServiceAttachmentRemoteId Parse(string identifier, uint cdnNumber) =>
        cdnNumber < 3 && ulong.TryParse(identifier, NumberStyles.None, CultureInfo.InvariantCulture, out ulong value)
            ? new V2(value) : new V4(identifier);
}

/// <summary>A pointer to a remote attachment, including the key and integrity metadata.</summary>
public sealed class SignalServiceAttachmentPointer : SignalServiceAttachment
{
    /// <summary>The CDN number.</summary>
    public required uint CdnNumber { get; init; }

    /// <summary>The remote attachment identity.</summary>
    public required SignalServiceAttachmentRemoteId RemoteId { get; init; }

    /// <summary>The attachment encryption and MAC keys.</summary>
    public required ByteString Key { get; init; }

    /// <summary>The original plaintext length.</summary>
    public uint? Size { get; init; }

    /// <summary>The transmitted digest of the encrypted attachment.</summary>
    public ByteString? Digest { get; init; }

    /// <summary>Concatenated incremental MACs for the ciphertext.</summary>
    public ByteString? IncrementalDigest { get; init; }

    /// <summary>The size of a chunk covered by one incremental MAC.</summary>
    public uint? IncrementalMacChunkSize { get; init; }

    /// <summary>The audio waveform values, if supplied.</summary>
    public ByteString? AudioWaveform { get; init; }

    /// <summary>The audio duration in seconds, if supplied.</summary>
    public float? AudioDurationSeconds { get; init; }

    /// <summary>Converts a serialized Signal-Android attachment pointer.</summary>
    public static SignalServiceAttachmentPointer Parse(ReadOnlySpan<byte> bytes) => FromProto(AttachmentPointer.Parser.ParseFrom(bytes));

    /// <summary>Converts an attachment pointer, requiring a CDN, attachment identifier and key.</summary>
    public static SignalServiceAttachmentPointer FromProto(AttachmentPointer pointer)
    {
        ArgumentNullException.ThrowIfNull(pointer);
        if (!pointer.HasCdnNumber || !pointer.HasKey)
            throw new InvalidDataException("Attachment pointer is missing its CDN number or key.");
        SignalServiceAttachmentRemoteId remote = pointer.AttachmentIdentifierCase switch
        {
            AttachmentPointer.AttachmentIdentifierOneofCase.CdnId when pointer.CdnId != 0
                => new SignalServiceAttachmentRemoteId.V2(pointer.CdnId),
            AttachmentPointer.AttachmentIdentifierOneofCase.CdnKey
                => new SignalServiceAttachmentRemoteId.V4(pointer.CdnKey),
            _ => throw new InvalidDataException("Attachment pointer is missing its CDN location.")
        };
        return new()
        {
            CdnNumber = pointer.CdnNumber,
            RemoteId = remote,
            ContentType = pointer.HasContentType ? pointer.ContentType : null,
            Key = pointer.Key,
            Size = pointer.HasSize ? pointer.Size : null,
            Preview = pointer.HasThumbnail ? pointer.Thumbnail : null,
            Width = pointer.HasWidth ? pointer.Width : null,
            Height = pointer.HasHeight ? pointer.Height : null,
            Digest = pointer.HasDigest ? pointer.Digest : null,
            IncrementalDigest = pointer.HasIncrementalMac ? pointer.IncrementalMac : null,
            IncrementalMacChunkSize = pointer.HasChunkSize ? pointer.ChunkSize : null,
            FileName = pointer.HasFileName ? pointer.FileName : null,
            Flags = pointer.HasFlags ? pointer.Flags : null,
            Caption = pointer.Caption.Length != 0 ? pointer.Caption : null,
            BlurHash = pointer.HasBlurHash ? pointer.BlurHash : null,
            UploadTimestamp = pointer.HasUploadTimestamp ? pointer.UploadTimestamp : null,
            Uuid = pointer.ClientUuid.Length == 16 ? new Guid(pointer.ClientUuid.Span, bigEndian: true) : null,
            AudioWaveform = pointer.HasAudioWaveform ? pointer.AudioWaveform : null,
            AudioDurationSeconds = pointer.HasAudioDurationSeconds ? pointer.AudioDurationSeconds : null
        };
    }

    /// <summary>Converts a CDN-backed attachment to its message protobuf.</summary>
    public AttachmentPointer ToProto()
    {
        var pointer = new AttachmentPointer { CdnNumber = CdnNumber, Key = Key };
        switch (RemoteId)
        {
            case SignalServiceAttachmentRemoteId.V2 { CdnId: > 0 } v2:
                pointer.CdnId = v2.CdnId;
                break;
            case SignalServiceAttachmentRemoteId.V4 v4:
                pointer.CdnKey = v4.CdnKey;
                break;
            default:
                throw new InvalidOperationException("The attachment requires a message CDN identifier.");
        }
        if (ContentType is not null) pointer.ContentType = ContentType;
        if (Size is { } size) pointer.Size = size;
        if (Preview is not null) pointer.Thumbnail = Preview;
        if (Width is { } width) pointer.Width = width;
        if (Height is { } height) pointer.Height = height;
        if (Digest is not null) pointer.Digest = Digest;
        if (IncrementalDigest is not null) pointer.IncrementalMac = IncrementalDigest;
        if (IncrementalMacChunkSize is { } chunk) pointer.ChunkSize = chunk;
        if (FileName is not null) pointer.FileName = FileName;
        if (Flags is { } flags) pointer.Flags = flags;
        if (Caption is not null) pointer.Caption = Caption;
        if (BlurHash is not null) pointer.BlurHash = BlurHash;
        if (UploadTimestamp is { } timestamp) pointer.UploadTimestamp = timestamp;
        if (Uuid is { } uuid) pointer.ClientUuid = ByteString.CopyFrom(uuid.ToByteArray(bigEndian: true));
        if (AudioWaveform is not null) pointer.AudioWaveform = AudioWaveform;
        if (AudioDurationSeconds is { } duration) pointer.AudioDurationSeconds = duration;
        return pointer;
    }
}
