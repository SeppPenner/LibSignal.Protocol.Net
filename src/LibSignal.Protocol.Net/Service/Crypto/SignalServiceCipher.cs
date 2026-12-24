// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/EnvelopeContent.java,
// EnvelopeMetadata.kt, ContentHint.java, SignalServiceCipher.java and SignalServiceCipherResult.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service.Proto;
using WireMetadata = LibSignal.Service.Proto.Processing.EnvelopeMetadata;

namespace LibSignal.Service.Crypto;

/// <summary>Signal ciphertext metadata used when processing a service envelope.</summary>
/// <param name="SourceServiceId">The source's account or phone number identity.</param>
/// <param name="SourceE164">The sender phone number claimed in a validated certificate, if present.</param>
/// <param name="SourceDeviceId">The source device.</param>
/// <param name="SealedSender">Whether the envelope arrived anonymously and needs a delivery receipt.</param>
/// <param name="GroupId">The group identifier carried inside the sealed envelope, if supplied.</param>
/// <param name="DestinationServiceId">The local service identity associated with the selected protocol store.</param>
/// <param name="CiphertextMessageType">The protocol message type inside the service envelope.</param>
public sealed record EnvelopeMetadata(ServiceId SourceServiceId, string? SourceE164, DeviceId SourceDeviceId,
    bool SealedSender, ByteString? GroupId, ServiceId DestinationServiceId, CiphertextMessageType CiphertextMessageType)
{
    /// <summary>Encodes the decrypted metadata for local processing.</summary>
    public WireMetadata ToProto()
    {
        var metadata = new WireMetadata
        {
            SourceServiceId = ByteString.CopyFrom(SourceServiceId.ToBinary()),
            SourceDeviceId = SourceDeviceId.Value,
            SealedSender = SealedSender,
            DestinationServiceId = ByteString.CopyFrom(DestinationServiceId.ToBinary()),
            CiphertextMessageType = (int)CiphertextMessageType
        };
        if (SourceE164 is not null) metadata.SourceE164 = SourceE164;
        if (GroupId is not null) metadata.GroupId = GroupId;
        return metadata;
    }

    /// <summary>Decodes previously stored decrypted envelope metadata.</summary>
    public static EnvelopeMetadata FromProto(WireMetadata metadata) => new(
        ServiceId.ParseBinary(metadata.SourceServiceId.Span) ?? throw new InvalidDataException("Missing source service identifier."),
        metadata.HasSourceE164 ? metadata.SourceE164 : null,
        new DeviceId(metadata.SourceDeviceId),
        metadata.SealedSender,
        metadata.HasGroupId ? metadata.GroupId : null,
        ServiceId.ParseBinary(metadata.DestinationServiceId.Span) ?? throw new InvalidDataException("Missing destination service identifier."),
        (CiphertextMessageType)checked((byte)metadata.CiphertextMessageType));
}

/// <summary>The decrypted protobuf and its associated metadata.</summary>
/// <param name="Content">The decoded Signal service content.</param>
/// <param name="Metadata">The metadata for local processing.</param>
public sealed record SignalServiceCipherResult(Content Content, EnvelopeMetadata Metadata);

/// <summary>A service protobuf to encrypt or an exceptional plaintext decryption error report.</summary>
public sealed class EnvelopeContent
{
    private readonly Content? encrypted;

    private EnvelopeContent(Content? encrypted, PlaintextContent? plaintext, ContentHint hint, ByteString? groupId)
    {
        this.encrypted = encrypted;
        PlaintextMessage = plaintext;
        Hint = hint;
        GroupId = groupId;
    }

    /// <summary>The resend hint used when the content is sealed.</summary>
    public ContentHint Hint { get; }

    /// <summary>The group identifier used when the content is sealed.</summary>
    public ByteString? GroupId { get; }

    /// <summary>The protobuf size, or the preframed plaintext body size.</summary>
    public int Size => encrypted?.CalculateSize() ?? PlaintextMessage!.Body.Length;

    internal PlaintextContent? PlaintextMessage { get; }

    /// <summary>Returns a copy of the message content when it represents a service protobuf.</summary>
    public Content? GetContent() => encrypted?.Clone();

    /// <summary>Creates content to encrypt using a Signal session.</summary>
    public static EnvelopeContent Encrypted(Content content, ContentHint hint = ContentHint.Default, ByteString? groupId = null) =>
        new(content.Clone(), null, hint, groupId);

    /// <summary>Creates an exceptional plaintext protocol message with the implicit hint.</summary>
    public static EnvelopeContent Plaintext(PlaintextContent content, ByteString? groupId = null) =>
        new(null, content ?? throw new ArgumentNullException(nameof(content)), ContentHint.Implicit, groupId);

    internal byte[] PaddedBytes() => PushTransportDetails.GetPaddedMessageBody(encrypted!.ToByteArray());
}

/// <summary>Encrypts and decrypts Signal service envelopes using the managed protocol stores.</summary>
public sealed class SignalServiceCipher
{
    private readonly ServiceId localId;
    private readonly ProtocolAddress local;
    private readonly string? localE164;
    private readonly IProtocolStore store;
    private readonly ISenderKeyStore? senderKeys;
    private readonly IReadOnlyList<PublicKey> trustRoots;
    private readonly Func<ProtocolAddress, Task>? resetSenderKeySharedWith;
    private readonly ISignalSessionLock sessionLock;

    /// <summary>Creates a service cipher for a local identity, its protocol stores and trusted sender certificate roots.</summary>
    public SignalServiceCipher(ServiceId localId, DeviceId device, IProtocolStore store,
        IReadOnlyList<PublicKey>? trustRoots = null, ISenderKeyStore? senderKeys = null, string? localE164 = null,
        Func<ProtocolAddress, Task>? resetSenderKeySharedWith = null, ISignalSessionLock? sessionLock = null)
    {
        this.localId = localId;
        local = localId.ToProtocolAddress(device);
        this.localE164 = localE164;
        this.store = store ?? throw new ArgumentNullException(nameof(store));
        this.trustRoots = trustRoots is null ? [] : [.. trustRoots];
        this.senderKeys = senderKeys ?? store as ISenderKeyStore;
        this.resetSenderKeySharedWith = resetSenderKeySharedWith;
        this.sessionLock = sessionLock ?? SignalSessionLock.ForStore(store);
    }

    /// <summary>Encrypts content to one device and optionally seals it with a sender certificate.</summary>
    public async Task<ChatDeviceMessage> EncryptAsync(ProtocolAddress destination, EnvelopeContent content, DateTimeOffset now,
        SenderCertificate? certificate = null)
    {
        using var lease = await sessionLock.AcquireAsync().ConfigureAwait(false);
        return await EncryptLockedAsync(destination, content, now, certificate).ConfigureAwait(false);
    }

    internal async Task<ChatDeviceMessage> EncryptLockedAsync(ProtocolAddress destination, EnvelopeContent content,
        DateTimeOffset now, SenderCertificate? certificate)
    {
        var session = new SignalSessionCipher(local, destination, store);
        var message = (CiphertextMessage?)content.PlaintextMessage ??
            await session.EncryptAsync(content.PaddedBytes(), now).ConfigureAwait(false);
        uint registrationId = await session.GetRemoteRegistrationIdAsync().ConfigureAwait(false);
        if (certificate is not null)
        {
            var sealedContent = UnidentifiedSenderMessageContent.Create(message, certificate, content.Hint,
                content.GroupId?.ToByteArray());
            byte[] ciphertext = await new SignalSealedSessionCipher(store).EncryptAsync(destination, sealedContent).ConfigureAwait(false);
            return new(ChatEnvelopeType.UnidentifiedSender, destination.DeviceId, registrationId, ciphertext);
        }

        var type = message.MessageType switch
        {
            CiphertextMessageType.Whisper => ChatEnvelopeType.DoubleRatchet,
            CiphertextMessageType.PreKey => ChatEnvelopeType.PreKey,
            CiphertextMessageType.Plaintext => ChatEnvelopeType.PlaintextContent,
            _ => throw new InvalidDataException("Unexpected outgoing service envelope type.")
        };
        return new(type, destination.DeviceId, registrationId, message.Serialize());
    }

    /// <summary>Creates a multi-recipient sealed sender message containing sender-key ciphertext.</summary>
    public async Task<byte[]> EncryptForGroupAsync(Guid distributionId, IReadOnlyList<ProtocolAddress> destinations,
        IReadOnlyList<SessionRecord> sessions, SenderCertificate certificate, Content content,
        ContentHint hint = ContentHint.Default, ByteString? groupId = null, IReadOnlyList<ServiceId>? excluded = null)
    {
        using var lease = await sessionLock.AcquireAsync().ConfigureAwait(false);
        return await EncryptForGroupLockedAsync(distributionId, destinations, sessions, certificate, content,
            hint, groupId, excluded).ConfigureAwait(false);
    }

    internal async Task<byte[]> EncryptForGroupLockedAsync(Guid distributionId, IReadOnlyList<ProtocolAddress> destinations,
        IReadOnlyList<SessionRecord> sessions, SenderCertificate certificate, Content content,
        ContentHint hint, ByteString? groupId, IReadOnlyList<ServiceId>? excluded)
    {
        var message = await new SignalGroupCipher(local, RequireSenderKeyStore()).EncryptAsync(distributionId,
            PushTransportDetails.GetPaddedMessageBody(content.ToByteArray())).ConfigureAwait(false);
        var sealedContent = UnidentifiedSenderMessageContent.Create(message, certificate, hint, groupId?.ToByteArray());
        return await new SignalSealedSessionCipher(store).EncryptMultiRecipientAsync(destinations, sessions, sealedContent, excluded)
            .ConfigureAwait(false);
    }

    /// <summary>Authenticates and decrypts a service envelope using its delivery timestamp for sender certificate validation.</summary>
    public async Task<SignalServiceCipherResult?> DecryptAsync(Envelope envelope)
    {
        using var lease = await sessionLock.AcquireAsync().ConfigureAwait(false);
        return await DecryptLockedAsync(envelope).ConfigureAwait(false);
    }

    internal async Task<SignalServiceCipherResult?> DecryptLockedAsync(Envelope envelope,
        Action<EnvelopeMetadata, ByteString, ContentHint>? onCiphertext = null)
    {
        if (!envelope.HasContent)
            return null;

        ServiceId? source = envelope.HasSourceServiceIdBinary
            ? ServiceId.ParseBinary(envelope.SourceServiceIdBinary.Span)
            : ServiceId.Parse(envelope.SourceServiceId);
        bool sealedSender = envelope.Type == Envelope.Types.Type.UnidentifiedSender;
        bool needsReceipt = sealedSender && source is null;
        string? e164 = null;
        ByteString? group = null;
        ProtocolAddress remote;
        CiphertextMessageType type;
        ContentHint hint = ContentHint.Default;
        ByteString ciphertext = envelope.Content;
        if (sealedSender)
        {
            var usmc = await new SignalSealedSessionCipher(store).OpenAsync(ciphertext.Memory).ConfigureAwait(false);
            var certificate = usmc.SenderCertificate;
            if (!envelope.HasServerTimestamp || !certificate.ValidateWithTrustRoots(trustRoots, new(envelope.ServerTimestamp)))
                throw SealedSender.InvalidEnvelope("Trust root validation failed.");
            source = Aci.Parse(certificate.SenderUuid)?.ToServiceId()
                ?? throw SealedSender.InvalidEnvelope("The sealed sender certificate is missing a valid ACI.");
            if (certificate.SenderDeviceId == local.DeviceId &&
                (source == localId || localE164 is not null && localE164 == certificate.SenderE164))
                throw new SignalProtocolException(SignalProtocolError.SealedSenderSelfSend, "Self send of a sealed sender message.");
            remote = source.Value.ToProtocolAddress(certificate.SenderDeviceId);
            type = usmc.MessageType;
            hint = ServiceCrypto.GetContentHint((uint)usmc.ContentHint);
            ciphertext = ByteString.CopyFrom(usmc.Contents);
            e164 = certificate.SenderE164;
            if (usmc.GetGroupId() is { } groupId)
                group = ByteString.CopyFrom(groupId);
        }
        else
        {
            if (source is null || source.Value.Uuid == Guid.Empty || !envelope.HasSourceDeviceId || envelope.SourceDeviceId > int.MaxValue)
                throw new InvalidDataException("The identified envelope is missing a valid source address.");
            remote = source.Value.ToProtocolAddress(new DeviceId((int)envelope.SourceDeviceId));
            type = envelope.Type switch
            {
                Envelope.Types.Type.DoubleRatchet => CiphertextMessageType.Whisper,
                Envelope.Types.Type.PrekeyMessage => CiphertextMessageType.PreKey,
                Envelope.Types.Type.PlaintextContent => CiphertextMessageType.Plaintext,
                _ => throw new InvalidDataException("Unexpected service envelope type.")
            };
        }

        var metadata = new EnvelopeMetadata(source.Value, e164, remote.DeviceId, needsReceipt, group, localId, type);
        onCiphertext?.Invoke(metadata, ciphertext, hint);
        ReadOnlyMemory<byte> padded = type switch
        {
            CiphertextMessageType.SenderKey => await new SignalGroupCipher(remote, RequireSenderKeyStore()).DecryptAsync(ciphertext.Memory)
                .ConfigureAwait(false),
            CiphertextMessageType.Plaintext => PlaintextContent.Deserialize(ciphertext.Span).Body,
            _ => await new SignalSessionCipher(local, remote, store).DecryptAsync(CiphertextMessage.Deserialize(type, ciphertext.Span))
                .ConfigureAwait(false)
        };
        if (type == CiphertextMessageType.PreKey && resetSenderKeySharedWith is not null)
            await resetSenderKeySharedWith(remote).ConfigureAwait(false);
        var content = Content.Parser.ParseFrom(PushTransportDetails.GetStrippedPaddingMessageBody(padded.Span));
        if (type == CiphertextMessageType.Plaintext)
            PlaintextContent.ExtractDecryptionError(padded.Span);
        return new(content, metadata);
    }

    private ISenderKeyStore RequireSenderKeyStore() =>
        senderKeys ?? throw new InvalidOperationException("A sender-key store is required for group messages.");
}
