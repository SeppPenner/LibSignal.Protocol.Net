// SPDX-License-Identifier: AGPL-3.0-only
// Follows lib/libsignal-service/src/main/protowire (Signal-Android v8.40.2).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Service.Proto;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using LibSignal.Service.Proto.Registration;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Verifies the Android service protobuf encodings and field presence.</summary>
[TestClass]
public sealed class ServiceWireTests
{
    /// <summary>Preserves explicitly set proto2 defaults and unknown fields.</summary>
    [TestMethod]
    public void Proto2PresenceAndUnknownField()
    {
        byte[] wire = Convert.FromHexString("0A003800A00601");
        var message = DataMessage.Parser.ParseFrom(wire);

        Assert.IsTrue(message.HasBody);
        Assert.AreEqual("", message.Body);
        Assert.IsTrue(message.HasTimestamp);
        Assert.AreEqual(0UL, message.Timestamp);
        Assert.IsFalse(message.HasExpireTimer);
        CollectionAssert.AreEqual(wire, message.Clone().ToByteArray());
    }

    /// <summary>Preserves explicitly set proto3 optional defaults, including optional enums.</summary>
    [TestMethod]
    public void Proto3OptionalPresence()
    {
        byte[] wire = Convert.FromHexString("0A003800");
        var message = RegistrationProvisionMessage.Parser.ParseFrom(wire);

        Assert.IsTrue(message.HasE164);
        Assert.IsTrue(message.HasTier);
        Assert.AreEqual(RegistrationProvisionMessage.Types.Tier.Free, message.Tier);
        Assert.IsFalse(message.HasBackupTimestampMs);
        CollectionAssert.AreEqual(wire, message.ToByteArray());
    }

    /// <summary>Resolves imported descriptors and uses their upstream protobuf packages.</summary>
    [TestMethod]
    public void ImportedDescriptors()
    {
        Assert.AreSame(GroupsReflection.Descriptor, DecryptedGroupsReflection.Descriptor.Dependencies[0]);
        Assert.AreSame(SignalServiceReflection.Descriptor, SignalServiceLegacyReflection.Descriptor.Dependencies[0]);
        Assert.AreEqual("signal.DecryptedMember", DecryptedMember.Descriptor.FullName);
        Assert.AreEqual("signalservice.DataMessage", DataMessage.Descriptor.FullName);
    }

    /// <summary>Uses the final attachment identifier when both oneof fields appear.</summary>
    [TestMethod]
    public void AttachmentIdentifierOneof()
    {
        var message = AttachmentPointer.Parser.ParseFrom(Convert.FromHexString("0901000000000000007A016B"));

        Assert.AreEqual(AttachmentPointer.AttachmentIdentifierOneofCase.CdnKey, message.AttachmentIdentifierCase);
        Assert.AreEqual("k", message.CdnKey);
        Assert.IsFalse(message.HasCdnId);
        CollectionAssert.AreEqual(Convert.FromHexString("7A016B"), message.ToByteArray());
    }
}
