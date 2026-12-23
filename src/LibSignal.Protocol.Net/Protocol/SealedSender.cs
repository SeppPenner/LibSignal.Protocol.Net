// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using static LibSignal.Protocol.SealedSenderV2SentMessage;

namespace LibSignal.Protocol;

/// <summary>A decrypted session message and the identifiers from its validated sender certificate.</summary>
/// <param name="SenderUuid">The sender's UUID string.</param>
/// <param name="SenderE164">The sender's optional E.164 phone number.</param>
/// <param name="DeviceId">The sender's device identifier.</param>
/// <param name="Message">The plaintext session message.</param>
public sealed record SealedSenderDecryptionResult(string SenderUuid, string? SenderE164, DeviceId DeviceId, byte[] Message);

/// <summary>Encrypts and decrypts Signal's sealed sender v1 and v2 envelopes.</summary>
public static class SealedSender
{
    /// <summary>Encrypts a session message and wraps it in a sealed sender v1 envelope.</summary>
    public static Task<byte[]> EncryptAsync(ProtocolAddress destination, SenderCertificate sender,
        ReadOnlyMemory<byte> plaintext, IProtocolStore store, DateTimeOffset now, RandomNumberGenerator? random = null) =>
        EncryptAsync(destination, sender, plaintext, store, store, now, random);

    /// <summary>Encrypts and seals a session message using separate session and identity stores.</summary>
    public static async Task<byte[]> EncryptAsync(ProtocolAddress destination, SenderCertificate sender,
        ReadOnlyMemory<byte> plaintext, ISessionStore sessions, IIdentityKeyStore identities, DateTimeOffset now,
        RandomNumberGenerator? random = null)
    {
        var local = new ProtocolAddress(sender.SenderUuid, sender.SenderDeviceId);
        var ciphertext = await SessionCipher.EncryptAsync(plaintext, destination, local, sessions, identities, now, random)
            .ConfigureAwait(false);
        return await EncryptFromUsmcAsync(destination, UnidentifiedSenderMessageContent.Create(ciphertext, sender),
            identities, random).ConfigureAwait(false);
    }

    /// <summary>Wraps existing Signal message content in a sealed sender v1 envelope for one recipient.</summary>
    public static async Task<byte[]> EncryptFromUsmcAsync(ProtocolAddress destination,
        UnidentifiedSenderMessageContent content, IIdentityKeyStore identities, RandomNumberGenerator? random = null)
    {
        var sender = await identities.GetIdentityKeyPairAsync().ConfigureAwait(false);
        var recipient = await identities.GetIdentityAsync(destination).ConfigureAwait(false) ??
            throw MissingIdentity(destination, "sealed_sender_encrypt_from_usmc");
        return SealedSenderV1.Encrypt(content, sender, recipient.PublicKey, random);
    }

    /// <summary>Creates a sealed sender v2 SentMessage with one shared payload and per-recipient key material.</summary>
    /// <remarks>Each destination must have a matching session at the same index. Group devices by service ID to
    /// reuse their recipient key material.</remarks>
    public static async Task<byte[]> EncryptMultiRecipientAsync(IReadOnlyList<ProtocolAddress> destinations,
        IReadOnlyList<SessionRecord> destinationSessions, IReadOnlyList<ServiceId> excludedRecipients,
        UnidentifiedSenderMessageContent content, IIdentityKeyStore identities, RandomNumberGenerator? random = null)
    {
        if (destinations.Count != destinationSessions.Count)
            throw new SignalProtocolException(SignalProtocolError.InvalidArgument,
                "Must have the same number of destination sessions as addresses.");
        var sender = await identities.GetIdentityKeyPairAsync().ConfigureAwait(false);
        var messageKey = new byte[SealedSenderV2.MessageKeySize];
        try
        {
            if (random is null)
                RandomNumberGenerator.Fill(messageKey);
            else
                random.GetBytes(messageKey);
            var ephemeral = SealedSenderV2.DeriveEphemeralKey(messageKey);
            var ciphertext = SealedSenderV2.EncryptContent(messageKey, content.SerializedBytes);

            var groups = new List<(PublicKey Key, int Start, int End)>();
            for (int start = 0; start < destinations.Count;)
            {
                var destination = destinations[start];
                int end = start + 1;
                while (end < destinations.Count && destinations[end].Name == destination.Name)
                    end++;
                var identity = await identities.GetIdentityAsync(destination).ConfigureAwait(false) ??
                    throw MissingIdentity(destination, "sealed_sender_multi_recipient_encrypt_impl");
                groups.Add((identity.PublicKey, start, end));
                start = end;
            }

            using var output = new MemoryStream();
            output.WriteByte(ServiceIdVersion);
            using (var prefix = new CodedOutputStream(output, leaveOpen: true))
                prefix.WriteUInt32((uint)groups.Count + (uint)excludedRecipients.Count);
            foreach (var (key, start, end) in groups)
                WriteRecipient(output, destinations, destinationSessions, key, start, end, sender, ephemeral, messageKey);
            foreach (ServiceId excluded in excludedRecipients)
            {
                output.Write(excluded.ToFixedWidthBinary());
                output.WriteByte(0);
            }
            output.Write(ephemeral.PublicKey.GetPublicKeyBytes());
            output.Write(ciphertext);
            return output.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(messageKey);
        }
    }

    /// <summary>Authenticates and extracts the inner content of a sealed sender v1 or v2 ReceivedMessage.</summary>
    /// <remarks>Validate the sender certificate against a trusted root before processing the inner content.</remarks>
    public static async Task<UnidentifiedSenderMessageContent> DecryptToUsmcAsync(ReadOnlyMemory<byte> ciphertext,
        IIdentityKeyStore identities)
    {
        var recipient = await identities.GetIdentityKeyPairAsync().ConfigureAwait(false);
        if (ciphertext.IsEmpty)
            throw InvalidEnvelope("Message was empty.");
        byte version = (byte)(ciphertext.Span[0] >> 4);
        return version switch
        {
            0 or 1 => SealedSenderV1.Decrypt(ciphertext.Span[1..], recipient),
            2 => SealedSenderV2.Decrypt(ciphertext.Span[1..], recipient),
            _ => throw new SignalProtocolException(SignalProtocolError.UnknownSealedSenderVersion,
                $"Unknown sealed sender message version {version}."),
        };
    }

    /// <summary>Validates the sender and decrypts the inner session message using a combined store.</summary>
    public static Task<SealedSenderDecryptionResult> DecryptAsync(ReadOnlyMemory<byte> ciphertext, PublicKey trustRoot,
        Timestamp timestamp, string? localE164, ProtocolAddress local, IProtocolStore store) =>
        DecryptAsync(ciphertext, trustRoot, timestamp, localE164, local, store, store, store, store, store);

    /// <summary>Validates the sender, rejects self-sends, and decrypts the inner session message.</summary>
    public static async Task<SealedSenderDecryptionResult> DecryptAsync(ReadOnlyMemory<byte> ciphertext, PublicKey trustRoot,
        Timestamp timestamp, string? localE164, ProtocolAddress local, ISessionStore sessions, IIdentityKeyStore identities,
        IPreKeyStore preKeys, ISignedPreKeyStore signedPreKeys, IKyberPreKeyStore kyberPreKeys)
    {
        var content = await DecryptToUsmcAsync(ciphertext, identities).ConfigureAwait(false);
        var sender = content.SenderCertificate;
        if (!sender.Validate(trustRoot, timestamp))
            throw InvalidEnvelope("Trust root validation failed.");
        if (sender.SenderDeviceId == local.DeviceId &&
            (sender.SenderUuid == local.Name || (localE164 is not null && localE164 == sender.SenderE164)))
        {
            throw new SignalProtocolException(SignalProtocolError.SealedSenderSelfSend,
                "Self send of a sealed sender message.");
        }

        if (content.MessageType is not (CiphertextMessageType.Whisper or CiphertextMessageType.PreKey))
            throw new SignalProtocolException(SignalProtocolError.InvalidMessage,
                $"Unexpected message type for sealed_sender_decrypt: {content.MessageType}.");
        var message = CiphertextMessage.Deserialize(content.MessageType, content.Contents);
        var remote = new ProtocolAddress(sender.SenderUuid, sender.SenderDeviceId);
        byte[] plaintext = await SessionCipher.DecryptAsync(message, remote, local, sessions, identities, preKeys,
            signedPreKeys, kyberPreKeys).ConfigureAwait(false);
        return new(sender.SenderUuid, sender.SenderE164, sender.SenderDeviceId, plaintext);
    }

    internal static SignalProtocolException InvalidEnvelope(string message, Exception? inner = null) =>
        new(SignalProtocolError.InvalidSealedSenderMessage, message, inner);

    private static SignalProtocolException MissingIdentity(ProtocolAddress destination, string operation) =>
        new(SignalProtocolError.SessionNotFound, $"No session with {destination} for {operation}.");

    private static void WriteRecipient(Stream output, IReadOnlyList<ProtocolAddress> destinations,
        IReadOnlyList<SessionRecord> sessions, PublicKey recipient, int start, int end, IdentityKeyPair sender,
        KeyPair ephemeral, ReadOnlySpan<byte> messageKey)
    {
        string name = destinations[start].Name;
        ServiceId serviceId = ServiceId.Parse(name) ?? throw new SignalProtocolException(SignalProtocolError.InvalidArgument,
            $"Multi-recipient sealed sender requires recipients' ServiceId (not {name}).");
        output.Write(serviceId.ToFixedWidthBinary());
        Span<byte> device = stackalloc byte[3];
        for (int i = start; i < end; i++)
        {
            uint registrationId;
            try
            {
                registrationId = sessions[i].RemoteRegistrationId;
            }
            catch (SignalProtocolException exception)
            {
                throw new SignalProtocolException(SignalProtocolError.InvalidState,
                    $"Cannot get registration ID from session with {destinations[i]} (maybe it was recently archived).", exception);
            }
            if (registrationId > RegistrationIdMask)
                throw new SignalProtocolException(SignalProtocolError.InvalidRegistrationId,
                    $"Invalid registration ID {registrationId} for {destinations[i]}.");
            device[0] = destinations[i].DeviceId.Value;
            if (i + 1 < end)
                registrationId |= HasMoreDevices;
            BinaryPrimitives.WriteUInt16BigEndian(device[1..], (ushort)registrationId);
            output.Write(device);
        }

        Span<byte> encryptedKey = stackalloc byte[SealedSenderV2.MessageKeySize];
        SealedSenderV2.AgreementXor(ephemeral, recipient, receiving: false, messageKey, encryptedKey);
        output.Write(encryptedKey);
        Span<byte> tag = stackalloc byte[SealedSenderV2.AuthenticationTagSize];
        SealedSenderV2.ComputeAuthenticationTag(sender, recipient, receiving: false, ephemeral.PublicKey, encryptedKey, tag);
        output.Write(tag);
    }
}
