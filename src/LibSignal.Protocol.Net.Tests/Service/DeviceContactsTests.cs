// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/messages/multidevice/DeviceContactsReaderTest.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Linq;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Messages.Multidevice;
using LibSignal.Service.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the linked-device contact framing and the lifetime of inline avatar streams.</summary>
[TestClass]
public sealed class DeviceContactsTests
{
    private static readonly Aci Aci = new(Guid.Parse("224f3e5a-2086-45f1-b527-db88bb422d6d"));
    private const string Number = "+14155550100";

    /// <summary>Round-trips all fields, including independent ACI and E164 addresses.</summary>
    [TestMethod]
    [DataRow(true, true)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    public void ContactRoundTrip(bool useAci, bool useNumber)
    {
        var source = new MemoryStream([1, 2, 3]);
        var first = new DeviceContact(useAci ? Aci : null, useNumber ? Number : null)
        {
            Name = new string('a', 150),
            Avatar = new(source, 77, "image/png"),
            ExpireTimer = 15,
            ExpireTimerVersion = 2,
            InboxPosition = 0
        };
        var second = new DeviceContact(Aci) { Name = "second", ExpireTimer = 0, ExpireTimerVersion = 0, InboxPosition = 0 };
        using var buffer = Write(first, second);
        Assert.IsFalse(source.CanRead);
        using var reader = new DeviceContactsReader(buffer).Contacts().GetEnumerator();
        Assert.IsTrue(reader.MoveNext());
        var actual = reader.Current;
        Assert.AreEqual(first.Aci, actual.Aci);
        Assert.AreEqual(first.E164, actual.E164);
        Assert.AreEqual(first.Name, actual.Name);
        Assert.AreEqual(first.ExpireTimer, actual.ExpireTimer);
        Assert.AreEqual(first.ExpireTimerVersion, actual.ExpireTimerVersion);
        Assert.AreEqual(first.InboxPosition, actual.InboxPosition);
        Assert.AreEqual(3L, actual.Avatar!.Length);
        Assert.AreEqual("image/png", actual.Avatar.ContentType);
        using var avatar = new MemoryStream();
        actual.Avatar.Input.CopyTo(avatar);
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, avatar.ToArray());
        Assert.IsTrue(reader.MoveNext());
        Assert.AreEqual("second", reader.Current.Name);
        Assert.IsNull(reader.Current.ExpireTimer);
        Assert.IsNull(reader.Current.ExpireTimerVersion);
        Assert.AreEqual(0U, reader.Current.InboxPosition);
        Assert.IsFalse(reader.MoveNext());
    }

    /// <summary>Skips an unread, partially read or closed avatar before the next record.</summary>
    [TestMethod]
    [DataRow(0, false)]
    [DataRow(1, false)]
    [DataRow(1, true)]
    [DataRow(4, true)]
    public void AvatarAlignment(int bytesRead, bool dispose)
    {
        using var buffer = Write(
            new DeviceContact(Aci) { Avatar = new(new MemoryStream([1, 2, 3, 4]), 4, "image/png") },
            new DeviceContact(e164: Number) { Avatar = new(new MemoryStream([5, 6]), 2, "image/jpeg") });
        using var contacts = new DeviceContactsReader(buffer).Contacts().GetEnumerator();
        Assert.IsTrue(contacts.MoveNext());
        var first = contacts.Current.Avatar!.Input;
        for (int i = 0; i < bytesRead; i++)
            Assert.AreEqual(i + 1, first.ReadByte());
        if (dispose)
            first.Dispose();
        Assert.IsTrue(contacts.MoveNext());
        Assert.IsTrue(buffer.CanRead);
        Assert.AreEqual(Number, contacts.Current.E164);
        Assert.AreEqual(5, contacts.Current.Avatar!.Input.ReadByte());
        Assert.IsFalse(contacts.MoveNext());
    }

    /// <summary>Reads both ACI encodings and skips contacts without a usable address.</summary>
    [TestMethod]
    [DataRow(0, false, 1)]
    [DataRow(1, false, 1)]
    [DataRow(1, true, 0)]
    [DataRow(2, false, 0)]
    [DataRow(3, false, 0)]
    [DataRow(4, true, 0)]
    public void WireAddresses(int identity, bool e164, int skipped)
    {
        using var wire = new MemoryStream();
        var first = new ContactDetails { Name = "first", Avatar = new ContactDetails.Types.Avatar { Length = 2 } };
        if (identity == 1) first.Aci = "invalid";
        if (identity == 2) first.Aci = Aci.ToString();
        if (identity == 3)
        {
            first.Aci = "00000000-0000-0000-0000-000000000001";
            first.AciBinary = ByteString.CopyFrom(Aci.ToBinary());
        }
        if (identity == 4) first.AciBinary = ByteString.CopyFrom(new byte[16]);
        if (e164) first.Number = Number;
        first.WriteDelimitedTo(wire);
        wire.Write([3, 7]);
        new ContactDetails { Number = Number, Name = "last" }.WriteDelimitedTo(wire);
        wire.Position = 0;
        var reader = new DeviceContactsReader(wire);
        var contacts = reader.Contacts().ToArray();
        Assert.AreEqual(skipped, reader.SkippedRecords);
        Assert.AreEqual(2 - skipped, contacts.Length);
        Assert.AreEqual("last", contacts[^1].Name);
        if (skipped == 0)
        {
            Assert.AreEqual(identity is 2 or 3 ? Aci : (Aci?)null, contacts[0].Aci);
            Assert.AreEqual(e164 ? Number : null, contacts[0].E164);
            Assert.AreEqual("image/*", contacts[0].Avatar!.ContentType);
        }
    }

    /// <summary>Distinguishes an empty avatar from metadata with no size.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void WireAvatarPresence(bool hasLength)
    {
        using var wire = new MemoryStream();
        var value = new ContactDetails { Number = Number, Avatar = new() { ContentType = "image/png" } };
        if (hasLength) value.Avatar.Length = 0;
        value.WriteDelimitedTo(wire);
        wire.Position = 0;
        var contact = new DeviceContactsReader(wire).Contacts().Single();
        Assert.AreEqual(hasLength, contact.Avatar is not null);
        if (hasLength)
        {
            Assert.AreEqual(0L, contact.Avatar!.Length);
            Assert.AreEqual("image/png", contact.Avatar.ContentType);
        }
    }

    /// <summary>Rejects malformed contact protobufs, invalid lengths and truncated records.</summary>
    [TestMethod]
    [DataRow("")]
    [DataRow("01FF")]
    [DataRow("80")]
    [DataRow("050A012B")]
    [DataRow("818040")]
    [DataRow("8080808008")]
    [DataRow("FFFFFFFF07")]
    [DataRow("FFFFFFFF0F")]
    public void RecordFraming(string hex)
    {
        using var wire = new MemoryStream(Convert.FromHexString(hex));
        if (hex.Length == 0)
        {
            Assert.IsFalse(new DeviceContactsReader(wire).Contacts().Any());
            return;
        }

        using var next = new DeviceContactsReader(wire).Contacts().GetEnumerator();
        if (hex is "80" or "050A012B")
            Assert.ThrowsExactly<EndOfStreamException>(() => next.MoveNext());
        else if (hex == "01FF")
            Assert.ThrowsExactly<InvalidProtocolBufferException>(() => next.MoveNext());
        else
            Assert.ThrowsExactly<InvalidDataException>(() => next.MoveNext());
    }

    /// <summary>Keeps reading after an addressless record and stops at a malformed protobuf between valid contacts.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void MalformedMiddleRecord(bool malformed)
    {
        using var wire = new MemoryStream();
        new ContactDetails { Number = Number, Name = "first" }.WriteDelimitedTo(wire);
        if (malformed)
            wire.Write(Convert.FromHexString("04FFFFFFFF"));
        else
            new ContactDetails { Name = "no address", ExpireTimer = 0, ExpireTimerVersion = 0, InboxPosition = 0 }.WriteDelimitedTo(wire);
        new ContactDetails { Number = Number, Name = "last" }.WriteDelimitedTo(wire);
        wire.Position = 0;
        var contacts = new DeviceContactsReader(wire);
        using var reader = contacts.Contacts().GetEnumerator();
        Assert.IsTrue(reader.MoveNext());
        Assert.AreEqual("first", reader.Current.Name);
        if (malformed)
        {
            Assert.ThrowsExactly<InvalidProtocolBufferException>(() => reader.MoveNext());
            Assert.AreEqual(0, contacts.SkippedRecords);
        }
        else
        {
            Assert.IsTrue(reader.MoveNext());
            Assert.AreEqual("last", reader.Current.Name);
            Assert.IsFalse(reader.MoveNext());
            Assert.AreEqual(1, contacts.SkippedRecords);
        }
    }

    /// <summary>Ignores unknown protobuf fields without consuming the next contact.</summary>
    [TestMethod]
    public void UnknownFields()
    {
        byte[] details = new ContactDetails { Number = Number, ExpireTimer = 15, ExpireTimerVersion = 2 }.ToByteArray();
        using var wire = new MemoryStream();
        using (var prefix = new CodedOutputStream(wire, leaveOpen: true))
        {
            prefix.WriteUInt32((uint)details.Length + 3);
            prefix.Flush();
        }
        wire.Write(details);
        wire.Write(Convert.FromHexString("A00601"));
        new ContactDetails { Name = "last", AciBinary = ByteString.CopyFrom(Aci.ToBinary()) }.WriteDelimitedTo(wire);
        wire.Position = 0;
        var records = new DeviceContactsReader(wire).Contacts().ToArray();
        Assert.AreEqual(2, records.Length);
        Assert.AreEqual(15U, records[0].ExpireTimer);
        Assert.AreEqual(2U, records[0].ExpireTimerVersion);
        Assert.AreEqual("last", records[1].Name);
    }

    /// <summary>Decodes explicit positive and zero timers while preserving a zero inbox position.</summary>
    [TestMethod]
    [DataRow(0U, 0U)]
    [DataRow(30U, 4U)]
    public void WireTimers(uint timer, uint version)
    {
        using var wire = new MemoryStream();
        new ContactDetails { Number = Number, ExpireTimer = timer, ExpireTimerVersion = version, InboxPosition = 0 }
            .WriteDelimitedTo(wire);
        wire.Position = 0;
        var record = new DeviceContactsReader(wire).Contacts().Single();
        Assert.AreEqual(timer == 0 ? (uint?)null : timer, record.ExpireTimer);
        Assert.AreEqual(version == 0 ? (uint?)null : version, record.ExpireTimerVersion);
        Assert.AreEqual(0U, record.InboxPosition);
    }

    /// <summary>Keeps contacts aligned across large and small avatars with an unadorned contact between them.</summary>
    [TestMethod]
    public void DifferingAvatarSizes()
    {
        byte[] large = Enumerable.Range(0, 10_000).Select(value => unchecked((byte)value)).ToArray();
        byte[] small = [9, 8, 7];
        using var wire = Write(
            new DeviceContact(Aci, Number) { Name = "first", Avatar = new(new MemoryStream(large), large.Length, "image/*") },
            new DeviceContact(Aci) { Name = "second" },
            new DeviceContact(e164: Number) { Name = "third", Avatar = new(new MemoryStream(small), small.Length, "image/*") });
        using var contacts = new DeviceContactsReader(wire).Contacts().GetEnumerator();
        Assert.IsTrue(contacts.MoveNext());
        Assert.AreEqual("first", contacts.Current.Name);
        using var avatar = new MemoryStream();
        contacts.Current.Avatar!.Input.CopyTo(avatar);
        CollectionAssert.AreEqual(large, avatar.ToArray());
        Assert.IsTrue(contacts.MoveNext());
        Assert.AreEqual("second", contacts.Current.Name);
        Assert.IsNull(contacts.Current.Avatar);
        Assert.IsTrue(contacts.MoveNext());
        Assert.AreEqual("third", contacts.Current.Name);
        avatar.SetLength(0);
        contacts.Current.Avatar!.Input.CopyTo(avatar);
        CollectionAssert.AreEqual(small, avatar.ToArray());
        Assert.IsFalse(contacts.MoveNext());
    }

    /// <summary>Uses the upstream wildcard content type when an avatar's content type is absent.</summary>
    [TestMethod]
    public void MissingAvatarContentType()
    {
        using var wire = new MemoryStream();
        new ContactDetails { Number = Number, Avatar = new() { Length = 1 } }.WriteDelimitedTo(wire);
        wire.WriteByte(3);
        wire.Position = 0;
        using var reader = new DeviceContactsReader(wire).Contacts().GetEnumerator();
        Assert.IsTrue(reader.MoveNext());
        Assert.AreEqual("image/*", reader.Current.Avatar!.ContentType);
        Assert.AreEqual(3, reader.Current.Avatar.Input.ReadByte());
        Assert.IsFalse(reader.MoveNext());
    }

    /// <summary>Fails on truncated avatars even if the caller skips them.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void TruncatedAvatar(bool readAvatar)
    {
        using var wire = new MemoryStream();
        new ContactDetails { Number = Number, Avatar = new() { Length = 2 } }.WriteDelimitedTo(wire);
        wire.WriteByte(11);
        wire.Position = 0;
        using var reader = new DeviceContactsReader(wire).Contacts().GetEnumerator();
        Assert.IsTrue(reader.MoveNext());
        if (readAvatar)
            Assert.ThrowsExactly<EndOfStreamException>(() => reader.Current.Avatar!.Input.CopyTo(Stream.Null));
        else
            Assert.ThrowsExactly<EndOfStreamException>(() => reader.MoveNext());
    }

    /// <summary>Rejects an out-of-range avatar length and closes empty input avatars on write.</summary>
    [TestMethod]
    public void AvatarLength()
    {
        var emptyAvatar = new MemoryStream();
        using var buffer = Write(new DeviceContact(Aci) { Avatar = new(emptyAvatar, 12, "image/png") });
        Assert.IsFalse(emptyAvatar.CanRead);
        Assert.IsNull(new DeviceContactsReader(buffer).Contacts().Single().Avatar);

        using var wire = new MemoryStream();
        new ContactDetails { Number = Number, Avatar = new() { Length = uint.MaxValue } }.WriteDelimitedTo(wire);
        wire.Position = 0;
        Assert.ThrowsExactly<InvalidDataException>(() => new DeviceContactsReader(wire).Contacts().ToArray());
    }

    private static MemoryStream Write(params DeviceContact[] contacts)
    {
        var buffer = new MemoryStream();
        using (var writer = new DeviceContactsWriter(buffer, leaveOpen: true))
        {
            foreach (var contact in contacts)
                writer.Write(contact);
        }
        buffer.Position = 0;
        return buffer;
    }
}
