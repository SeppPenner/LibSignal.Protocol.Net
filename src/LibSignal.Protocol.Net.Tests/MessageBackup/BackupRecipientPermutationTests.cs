// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/recipient.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using ContactVisibility = LibSignal.MessageBackup.Proto.Contact.Types.Visibility;
using IdentityState = LibSignal.MessageBackup.Proto.Contact.Types.IdentityState;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Exercises the upstream contact identifier, registration, name and timestamp permutations.</summary>
[TestClass]
public sealed class BackupRecipientPermutationTests
{
    private const ulong FarFuture = 100_000_000_000_000_000;
    private const ulong SelfId = 1_111_111_111;

    /// <summary>Enumerates changes and expected errors for a valid contact, individually.</summary>
    public static IEnumerable<(string Name, Action<Contact> Modify, string? Error)> ContactCases()
    {
        yield return ("baseline", _ => { }, null);
        yield return ("no ACI", x => x.ClearAci(), null);
        yield return ("no PNI", x => x.ClearPni(), null);
        yield return ("no ACI or PNI", x => { x.ClearAci(); x.ClearPni(); }, null);
        yield return ("no PNI or E164", x => { x.ClearPni(); x.ClearE164(); }, null);
        yield return ("no identifiers", x => { x.ClearAci(); x.ClearPni(); x.ClearE164(); }, "contact has neither an ACI, nor a PNI, nor an e164");
        yield return ("invalid ACI", x => x.Aci = ByteString.CopyFrom([.. x.Aci, 0xaa]), "invalid ACI");
        yield return ("invalid PNI", x => x.Pni = ByteString.CopyFrom([.. x.Pni, 0xaa]), "invalid PNI");
        yield return ("no profile key", x => x.ClearProfileKey(), null);
        yield return ("invalid profile key", x => x.ProfileKey = ByteString.CopyFrom([.. x.ProfileKey, 0xaa]), "profile key is present but invalid");
        yield return ("unknown registration", x => x.ClearRegistration(), "contact registered value is UNKNOWN");
        yield return ("no profile names", x => { x.ClearProfileGivenName(); x.ClearProfileFamilyName(); }, null);
        yield return ("hidden", x => x.Visibility = ContactVisibility.Hidden, null);
        yield return ("default visibility", x => x.Visibility = default, null);
        yield return ("invalid E164", x => x.E164 = 0, "invalid e164");
        yield return ("no E164", x => x.ClearE164(), null);
        yield return ("unverified identity", x => x.IdentityState = IdentityState.Unverified, null);
        yield return ("default identity", x => x.IdentityState = IdentityState.Default, null);
        yield return ("verified without key", x => x.ClearIdentityKey(), "missing identity key for contact marked VERIFIED");
        yield return ("unverified without key", x => { x.ClearIdentityKey(); x.IdentityState = IdentityState.Unverified; },
            "missing identity key for contact marked UNVERIFIED");
        yield return ("default without key", x => { x.ClearIdentityKey(); x.IdentityState = IdentityState.Default; }, null);
        yield return ("empty identity key", x => x.IdentityKey = ByteString.Empty, "identity key is present but invalid");
        yield return ("invalid unregistered time", x => x.NotRegistered = new() { UnregisteredTimestamp = FarFuture },
            "'Contact.notRegistered.unregisteredTimestamp' was too far");
        yield return ("no nickname", x => x.Nickname = null, null);
        yield return ("no given nickname", x => x.Nickname.Given = "", null);
        yield return ("no family nickname", x => x.Nickname.Family = "", null);
        yield return ("empty nickname", x => x.Nickname = new(), "Contact.nickname is present but empty");
        yield return ("no shared name", x => x.SharedName = null, null);
        yield return ("no shared given name", x => x.SharedName.Given = "", null);
        yield return ("no shared family name", x => x.SharedName.Family = "", null);
        yield return ("empty shared name", x => x.SharedName = new(), "Contact.sharedName is present but empty");
        yield return ("blocked with time", x => { x.Blocked = true; x.BlockedAtTimestamp = 1000; }, null);
        yield return ("blocked without time", x => x.Blocked = true, null);
        yield return ("block time without block", x => x.BlockedAtTimestamp = 1000, "contact has a blockedAtTimestamp but is not blocked");
        yield return ("invalid block time without block", x => x.BlockedAtTimestamp = FarFuture,
            "contact has a blockedAtTimestamp but is not blocked");
        yield return ("hidden with time", x => { x.Visibility = ContactVisibility.Hidden; x.HiddenAtTimestamp = 1000; }, null);
        yield return ("hidden message request with time", x => { x.Visibility = ContactVisibility.HiddenMessageRequest; x.HiddenAtTimestamp = 1000; }, null);
        yield return ("hidden without time", x => x.Visibility = ContactVisibility.Hidden, null);
        yield return ("hidden time without hidden", x => x.HiddenAtTimestamp = 1000, "contact has a hiddenAtTimestamp but is visible");
        yield return ("default visibility with time", x => { x.Visibility = default; x.HiddenAtTimestamp = 1000; },
            "contact has a hiddenAtTimestamp but is visible");
        yield return ("unrecognized visibility with time", x => { x.Visibility = (ContactVisibility)99; x.HiddenAtTimestamp = 1000; },
            "contact has a hiddenAtTimestamp but is visible");
        yield return ("unrecognized visibility without time", x => x.Visibility = (ContactVisibility)99, null);
        yield return ("invalid hidden time", x => { x.Visibility = ContactVisibility.Hidden; x.HiddenAtTimestamp = FarFuture; },
            "'Contact.hiddenAtTimestamp' was too far");
        yield return ("invalid hidden time without hidden", x => x.HiddenAtTimestamp = FarFuture,
            "contact has a hiddenAtTimestamp but is visible");
    }

    /// <summary>Validates each mutation in a fresh recipient context.</summary>
    [TestMethod]
    [DynamicData(nameof(ContactCases))]
    public void ContactFrame(string name, Action<Contact> modify, string? expected)
    {
        var recipient = new Recipient
        {
            Id = SelfId,
            Contact = new Contact
            {
                Aci = Repeat(0xaa, 16), Pni = Repeat(0xba, 16), E164 = 16_505_550_101,
                ProfileKey = Repeat(0x36, 32),
                NotRegistered = new(),
                Username = "example.1234",
                ProfileGivenName = "GivenName",
                ProfileFamilyName = "FamilyName",
                IdentityKey = ByteString.CopyFrom([0x05, .. Repeat(0x01, 32)]),
                IdentityState = IdentityState.Verified,
                Nickname = new Contact.Types.Name { Given = "GivenNickName", Family = "FamilyNickName" },
                SharedName = new Contact.Types.Name { Given = "GivenSharedName", Family = "FamilySharedName" },
                SystemGivenName = "GivenSystemName", SystemFamilyName = "FamilySystemName", SystemNickname = "SystemNickName", Note = "nb",
            },
        };
        modify(recipient.Contact);
        var rules = new RecipientRules();
        if (expected is null)
        {
            rules.Add(recipient);
            var actual = JsonSerializer.SerializeToElement(rules.Find(recipient.Id)!.Comparable).GetProperty("Contact");
            Contact source = recipient.Contact;
            Assert.AreEqual(source.HasAci ? "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" : null, actual.GetProperty("aci").GetString());
            Assert.AreEqual(source.HasPni ? "PNI:babababa-baba-baba-baba-babababababa" : null, actual.GetProperty("pni").GetString());
            Assert.AreEqual(source.HasProfileKey ? string.Concat(Enumerable.Repeat("36", 32)) : null, actual.GetProperty("profile_key").GetString());
            Assert.AreEqual(source.HasProfileGivenName ? "GivenName" : null, actual.GetProperty("profile_given_name").GetString());
            Assert.AreEqual(source.HasProfileFamilyName ? "FamilyName" : null, actual.GetProperty("profile_family_name").GetString());
            Assert.AreEqual("example.1234", actual.GetProperty("username").GetString());
            Assert.AreEqual(JsonValueKind.Null, actual.GetProperty("registration").GetProperty("NotRegistered").GetProperty("unregistered_at").ValueKind);
            Assert.AreEqual(source.HasE164 ? 16_505_550_101UL : null, OptionalNumber(actual.GetProperty("e164")));
            Assert.AreEqual(source.Blocked, actual.GetProperty("blocked").GetBoolean());
            Assert.AreEqual(source.BlockedAtTimestamp == 0 ? null : source.BlockedAtTimestamp, OptionalNumber(actual.GetProperty("blocked_at")));
            Assert.AreEqual(source.HiddenAtTimestamp == 0 ? null : source.HiddenAtTimestamp, OptionalNumber(actual.GetProperty("hidden_at")));
            Assert.AreEqual(source.Visibility switch { ContactVisibility.Hidden => "HIDDEN",
                ContactVisibility.HiddenMessageRequest => "HIDDEN_MESSAGE_REQUEST", _ => "VISIBLE" }, actual.GetProperty("visibility").GetString());
            Assert.IsFalse(actual.GetProperty("profile_sharing").GetBoolean());
            Assert.IsFalse(actual.GetProperty("hide_story").GetBoolean());
            Assert.AreEqual(source.IdentityState.ToString().ToUpperInvariant(), actual.GetProperty("identity_state").GetString());
            var key = actual.GetProperty("identity_key");
            if (source.HasIdentityKey)
                CollectionAssert.AreEqual(new[] { 5 }.Concat(Enumerable.Repeat(1, 32)).ToArray(), key.EnumerateArray().Select(x => x.GetInt32()).ToArray());
            else
                Assert.AreEqual(JsonValueKind.Null, key.ValueKind);
            AssertName(source.Nickname, actual.GetProperty("nickname"));
            AssertName(source.SharedName, actual.GetProperty("shared_name"));
            Assert.AreEqual("GivenSystemName", actual.GetProperty("system_given_name").GetString());
            Assert.AreEqual("FamilySystemName", actual.GetProperty("system_family_name").GetString());
            Assert.AreEqual("SystemNickName", actual.GetProperty("system_nickname").GetString());
            Assert.AreEqual("nb", actual.GetProperty("note").GetString());
            Assert.AreEqual(JsonValueKind.Null, actual.GetProperty("avatar_color").ValueKind);
            Assert.AreEqual(JsonValueKind.Null, actual.GetProperty("key_transparency_data").ValueKind);
        }
        else
        {
            var error = Assert.ThrowsExactly<BackupException>(() => rules.Add(recipient), name);
            Assert.AreEqual(BackupError.BackupValidation, error.Error, name);
            StringAssert.Contains(error.Message, expected, name);
        }
    }

    /// <summary>Requires a recipient destination and distinguishes absent and present unknown fields.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void OriginalMissingDestination(bool unknown)
    {
        var recipient = new Recipient { Id = SelfId };
        if (unknown)
        {
            using var wire = new MemoryStream();
            using (var output = new CodedOutputStream(wire, leaveOpen: true))
            {
                recipient.WriteTo(output);
                output.WriteTag(999, WireFormat.WireType.LengthDelimited);
                output.WriteBytes(ByteString.Empty);
            }
            recipient = Recipient.Parser.ParseFrom(wire.ToArray());
        }
        var error = Assert.ThrowsExactly<BackupException>(() => new RecipientRules().Add(recipient));
        Assert.AreEqual(BackupError.BackupValidation, error.Error);
        Assert.AreEqual($"recipient RecipientId({SelfId}) error: Recipient.destination is a oneof but is empty with {(unknown ? "unknown fields" : "no unknown fields")}",
            error.Message);
    }

    /// <summary>Projects the original Self destination and its absent avatar color.</summary>
    [TestMethod]
    public void OriginalSelfDestination()
    {
        var rules = new RecipientRules();
        rules.Add(new Recipient { Id = SelfId, Self = new Self() });
        var self = JsonSerializer.SerializeToElement(rules.Find(SelfId)!.Comparable).GetProperty("Self_");
        Assert.AreEqual(JsonValueKind.Null, self.GetProperty("avatar_color").ValueKind);
        Assert.HasCount(1, self.EnumerateObject().ToArray());
    }

    private static ByteString Repeat(byte value, int count) => ByteString.CopyFrom(Enumerable.Repeat(value, count).ToArray());

    private static ulong? OptionalNumber(JsonElement value) => value.ValueKind == JsonValueKind.Null ? null : value.GetUInt64();

    private static void AssertName(Contact.Types.Name? expected, JsonElement value)
    {
        if (expected is null)
            Assert.AreEqual(JsonValueKind.Null, value.ValueKind);
        else
        {
            Assert.AreEqual(expected.Given, value.GetProperty("given_name").GetString());
            Assert.AreEqual(expected.Family, value.GetProperty("family_name").GetString());
        }
    }
}
