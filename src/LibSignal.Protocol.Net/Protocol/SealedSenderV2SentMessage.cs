// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Numerics;
using LibSignal.Core;

namespace LibSignal.Protocol;

/// <summary>One target device and its session registration ID.</summary>
/// <param name="DeviceId">The recipient device.</param>
/// <param name="RegistrationId">The 14-bit registration ID.</param>
public readonly record struct SealedSenderV2Device(DeviceId DeviceId, ushort RegistrationId);

/// <summary>A recipient and its devices in a sealed sender v2 SentMessage.</summary>
public sealed class SealedSenderV2SentMessageRecipient
{
    internal SealedSenderV2SentMessageRecipient(byte[] message, Range keyMaterialRange, List<SealedSenderV2Device> devices)
    {
        Message = message;
        KeyMaterialRange = keyMaterialRange;
        Devices = devices.AsReadOnly();
    }

    internal byte[] Message { get; }
    internal Range KeyMaterialRange { get; }

    /// <summary>Gets the recipient's devices. An empty list marks an excluded recipient.</summary>
    public IReadOnlyList<SealedSenderV2Device> Devices { get; }
}

/// <summary>Parses sealed sender v2 SentMessages for fan-out into individual ReceivedMessages.</summary>
public sealed class SealedSenderV2SentMessage
{
    internal const byte UuidVersion = 0x22;
    internal const byte ServiceIdVersion = 0x23;
    internal const int KeyMaterialSize = 48;
    internal const int PublicKeySize = 32;
    internal const ushort RegistrationIdMask = 0x3FFF;
    internal const ushort HasMoreDevices = 0x8000;

    private readonly byte[] message;

    private SealedSenderV2SentMessage(byte version, byte[] message, int sharedOffset,
        OrderedDictionary<ServiceId, SealedSenderV2SentMessageRecipient> recipients)
    {
        Version = version;
        this.message = message;
        SharedBytesOffset = sharedOffset;
        Recipients = new ReadOnlyDictionary<ServiceId, SealedSenderV2SentMessageRecipient>(recipients);
    }

    /// <summary>Gets the original version byte.</summary>
    public byte Version { get; }

    /// <summary>Gets every included and excluded recipient in order of first appearance.</summary>
    public IReadOnlyDictionary<ServiceId, SealedSenderV2SentMessageRecipient> Recipients { get; }

    /// <summary>Gets the offset of the shared ephemeral public key and ciphertext in the original message.</summary>
    public int SharedBytesOffset { get; }

    /// <summary>Gets the shared ephemeral public key and ciphertext.</summary>
    public ReadOnlySpan<byte> SharedBytes => message.AsSpan(SharedBytesOffset);

    /// <summary>Parses a SentMessage using either UUID or fixed-width service ID recipient encoding.</summary>
    public static SealedSenderV2SentMessage Parse(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            throw new SignalProtocolException(SignalProtocolError.InvalidSealedSenderMessage, "Message was empty.");
        byte version = data[0];
        if (version is not (UuidVersion or ServiceIdVersion))
            throw new SignalProtocolException(SignalProtocolError.UnknownSealedSenderVersion,
                $"Unknown sealed sender message version {version}.");

        byte[] message = data.ToArray();
        ReadOnlySpan<byte> remaining = message.AsSpan(1);
        uint count = ReadRecipientCount(ref remaining);
        var parsed = new OrderedDictionary<ServiceId, (List<SealedSenderV2Device> Devices, Range KeyMaterial)>(
            (int)Math.Min(count, 6000));
        for (uint i = 0; i < count; i++)
        {
            var serviceId = (version == UuidVersion
                ? ServiceId.ParseBinary(Take(ref remaining, 16))
                : ServiceId.ParseFixedWidthBinary(Take(ref remaining, 17))) ?? throw SignalProtocolException.InvalidProtobuf();
            var devices = new List<SealedSenderV2Device>();
            byte deviceId = Take(ref remaining, 1)[0];
            Range keyMaterial = 0..0;
            if (deviceId != 0)
            {
                while (true)
                {
                    if (deviceId is < 1 or > 127)
                        throw SignalProtocolException.InvalidProtobuf();
                    ushort registration = BinaryPrimitives.ReadUInt16BigEndian(Take(ref remaining, 2));
                    devices.Add(new(new DeviceId(deviceId), (ushort)(registration & RegistrationIdMask)));
                    if ((registration & HasMoreDevices) == 0)
                        break;
                    deviceId = Take(ref remaining, 1)[0];
                }

                int start = message.Length - remaining.Length;
                Take(ref remaining, KeyMaterialSize);
                keyMaterial = start..(start + KeyMaterialSize);
            }

            if (parsed.TryGetValue(serviceId, out var existing))
            {
                if (existing.Devices.Count == 0 || devices.Count == 0)
                    throw new SignalProtocolException(SignalProtocolError.InvalidSealedSenderMessage,
                        "Recipient redundantly encoded as empty.");
                existing.Devices.AddRange(devices);
            }
            else
            {
                parsed.Add(serviceId, (devices, keyMaterial));
            }
        }

        if (remaining.Length < PublicKeySize)
            throw SignalProtocolException.InvalidProtobuf();
        var recipients = new OrderedDictionary<ServiceId, SealedSenderV2SentMessageRecipient>(parsed.Count);
        foreach (var (id, (devices, keyMaterial)) in parsed)
            recipients.Add(id, new(message, keyMaterial, devices));
        return new(version, message, message.Length - remaining.Length, recipients);
    }

    /// <summary>Returns the original byte range containing a recipient's key material.</summary>
    public Range GetRecipientKeyMaterialRange(SealedSenderV2SentMessageRecipient recipient)
    {
        if (recipient.Devices.Count != 0 && !ReferenceEquals(message, recipient.Message))
            throw new ArgumentException("The recipient belongs to a different SentMessage.", nameof(recipient));
        return recipient.KeyMaterialRange;
    }

    /// <summary>Builds the ReceivedMessage to deliver to every device of the specified recipient.</summary>
    public byte[] GetReceivedMessage(SealedSenderV2SentMessageRecipient recipient) =>
        [UuidVersion, .. recipient.Message.AsSpan()[recipient.KeyMaterialRange], .. SharedBytes];

    private static ReadOnlySpan<byte> Take(ref ReadOnlySpan<byte> remaining, int count)
    {
        if (remaining.Length < count)
            throw SignalProtocolException.InvalidProtobuf();
        var prefix = remaining[..count];
        remaining = remaining[count..];
        return prefix;
    }

    private static uint ReadRecipientCount(ref ReadOnlySpan<byte> remaining)
    {
        ulong count = 0;
        for (int i = 0; i < Math.Min(remaining.Length, 10); i++)
        {
            byte part = remaining[i];
            if (i == 9 && part > 1)
                break;
            count |= (ulong)(part & 0x7F) << (7 * i);
            if (part >= 0x80)
                continue;
            if (count > uint.MaxValue)
                break;
            // Prost advances by the canonical encoded length of the decoded value.
            remaining = remaining[(BitOperations.Log2(count) / 7 + 1)..];
            return (uint)count;
        }
        throw SignalProtocolException.InvalidProtobuf();
    }
}
