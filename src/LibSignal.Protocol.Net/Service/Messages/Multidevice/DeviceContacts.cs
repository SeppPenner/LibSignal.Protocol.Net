// Copyright 2024-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/messages/multidevice/DeviceContact.kt,
// DeviceContactAvatar.kt, DeviceContactsReader.kt and DeviceContactsWriter.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto;

namespace LibSignal.Service.Messages.Multidevice;

/// <summary>Avatar data carried immediately after a contact sync record.</summary>
/// <param name="Input">The raw avatar stream.</param>
/// <param name="Length">The declared byte length.</param>
/// <param name="ContentType">The avatar media type.</param>
public sealed record DeviceContactAvatar(Stream Input, long Length, string ContentType);

/// <summary>A contact transferred to or from a linked device.</summary>
public sealed record DeviceContact
{
    /// <summary>Creates a contact with an ACI or a phone number.</summary>
    public DeviceContact(Aci? aci = null, string? e164 = null)
    {
        if (aci is null && e164 is null)
            throw new ArgumentException("A linked-device contact needs an ACI or phone number.");
        Aci = aci;
        E164 = e164;
    }

    /// <summary>The contact's account identifier.</summary>
    public Aci? Aci { get; }

    /// <summary>The contact's phone number.</summary>
    public string? E164 { get; }

    /// <summary>The local contact name.</summary>
    public string? Name { get; init; }

    /// <summary>The optional avatar.</summary>
    public DeviceContactAvatar? Avatar { get; init; }

    /// <summary>The active expiration timer in seconds.</summary>
    public uint? ExpireTimer { get; init; }

    /// <summary>The expiration timer revision.</summary>
    public uint? ExpireTimerVersion { get; init; }

    /// <summary>The contact's inbox ordering position.</summary>
    public uint? InboxPosition { get; init; }
}

/// <summary>Reads length-delimited contact records followed by their optional raw avatar bytes.</summary>
public sealed class DeviceContactsReader(Stream input)
{
    private const int MaxDetailsLength = 1024 * 1024;
    private bool used;

    /// <summary>The number of successfully decoded records skipped because they lack a usable address.</summary>
    public int SkippedRecords { get; private set; }

    /// <summary>
    /// Enumerates contacts once. The reader leaves the source open. A contact's avatar is
    /// readable until enumeration reaches the next contact.
    /// </summary>
    public IEnumerable<DeviceContact> Contacts()
    {
        if (used)
            throw new InvalidOperationException("The contact sync stream has already been enumerated.");
        used = true;
        while (ReadLength() is { } length)
        {
            byte[] bytes = new byte[length];
            input.ReadExactly(bytes);
            ContactDetails details = ContactDetails.Parser.ParseFrom(bytes);
            AvatarStream? avatar = details.Avatar is { HasLength: true } avatarDetails
                ? new AvatarStream(input, avatarDetails.Length)
                : null;
            if (details.Avatar is { Length: > int.MaxValue })
                throw new InvalidDataException("Contact avatar length exceeds the Signal limit.");

            var aci = MessageConversions.ParseAci(details.Aci, details.AciBinary);
            if (aci is { Uuid: var id } && id == Guid.Empty)
                aci = null;
            if (aci is null && !details.HasNumber)
            {
                SkippedRecords++;
            }
            else
            {
                yield return new DeviceContact(aci, details.HasNumber ? details.Number : null)
                {
                    Name = details.HasName ? details.Name : null,
                    Avatar = avatar is null ? null : new(avatar, details.Avatar.Length,
                        details.Avatar.HasContentType ? details.Avatar.ContentType : "image/*"),
                    ExpireTimer = details.ExpireTimer > 0 ? details.ExpireTimer : null,
                    ExpireTimerVersion = details.ExpireTimerVersion > 0 ? details.ExpireTimerVersion : null,
                    InboxPosition = details.HasInboxPosition ? details.InboxPosition : null
                };
            }
            avatar?.Drain();
        }
    }

    private int? ReadLength()
    {
        int next = input.ReadByte();
        if (next < 0)
            return null;
        uint value = 0;
        for (int shift = 0; shift <= 28; shift += 7)
        {
            if (next < 0)
                throw new EndOfStreamException("Truncated contact length.");
            if (shift == 28 && next > 15)
                break;
            value |= (uint)(next & 0x7f) << shift;
            if ((next & 0x80) == 0)
            {
                if (value > MaxDetailsLength)
                    throw new InvalidDataException("Contact record length exceeds the Signal limit.");
                return (int)value;
            }
            next = input.ReadByte();
        }
        throw new InvalidDataException("Malformed contact record length.");
    }

    private sealed class AvatarStream(Stream input, long length) : Stream
    {
        private long remaining = length;
        private bool disposed;

        public override bool CanRead => !disposed;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length { get; } = length;
        public override long Position { get => Length - remaining; set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return Read(buffer.AsSpan(offset, count));
        }

        public override int Read(Span<byte> buffer)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            int count = (int)Math.Min(buffer.Length, remaining);
            if (count == 0)
                return 0;
            int read = input.Read(buffer[..count]);
            if (read == 0)
                throw new EndOfStreamException("Truncated contact avatar.");
            remaining -= read;
            return read;
        }

        internal void Drain()
        {
            Span<byte> buffer = stackalloc byte[4096];
            while (remaining > 0)
            {
                int count = (int)Math.Min(buffer.Length, remaining);
                input.ReadExactly(buffer[..count]);
                remaining -= count;
            }
            disposed = true;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                disposed = true;
            base.Dispose(disposing);
        }
    }
}

/// <summary>Writes device contact sync records with media bytes adjacent to their metadata.</summary>
public sealed class DeviceContactsWriter(Stream output, bool leaveOpen = false) : IDisposable
{
    private bool disposed;

    /// <summary>Writes one contact and consumes its avatar stream if present.</summary>
    public void Write(DeviceContact contact)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var avatarBytes = new MemoryStream();
        var details = new ContactDetails();
        if (contact.Aci is { } aci) details.AciBinary = MessageConversions.EncodeAci(aci);
        if (contact.E164 is not null) details.Number = contact.E164;
        if (contact.Name is not null) details.Name = contact.Name;
        if (contact.ExpireTimer is { } timer) details.ExpireTimer = timer;
        if (contact.ExpireTimerVersion is { } version) details.ExpireTimerVersion = version;
        if (contact.InboxPosition is { } position) details.InboxPosition = position;
        if (contact.Avatar is { } avatar)
        {
            using (avatar.Input)
                avatar.Input.CopyTo(avatarBytes);
            if (avatarBytes.Length != 0)
                details.Avatar = new ContactDetails.Types.Avatar { Length = (uint)avatarBytes.Length, ContentType = avatar.ContentType };
        }
        details.WriteDelimitedTo(output);
        avatarBytes.WriteTo(output);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        if (!leaveOpen)
            output.Dispose();
    }
}
