// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/recipient.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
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

    /// <summary>Enumerates changes and expected errors for a valid contact, individually.</summary>
    public static IEnumerable<(string Name, Action<Contact> Modify, string? Error)> ContactCases()
    {
        yield return ("no ACI", x => x.ClearAci(), null);
        yield return ("no PNI", x => x.ClearPni(), null);
        yield return ("no ACI or PNI", x => { x.ClearAci(); x.ClearPni(); }, null);
        yield return ("no PNI or E164", x => { x.ClearPni(); x.ClearE164(); }, null);
        yield return ("no identifiers", x => { x.ClearAci(); x.ClearPni(); x.ClearE164(); }, "contact has neither an ACI, nor a PNI, nor an e164");
        yield return ("invalid ACI", x => x.Aci = ByteString.CopyFrom(new byte[17]), "invalid ACI");
        yield return ("invalid PNI", x => x.Pni = ByteString.CopyFrom(new byte[17]), "invalid PNI");
        yield return ("no profile key", x => x.ClearProfileKey(), null);
        yield return ("invalid profile key", x => x.ProfileKey = ByteString.CopyFrom(new byte[33]), "profile key is present but invalid");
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
            Id = 1,
            Contact = new Contact
            {
                Aci = ByteString.CopyFrom(new Guid("11111111-1111-1111-1111-111111111111").ToByteArray()),
                Pni = ByteString.CopyFrom(new Guid("22222222-2222-2222-2222-222222222222").ToByteArray()),
                E164 = 18005550101,
                ProfileKey = ByteString.CopyFrom(new byte[32]),
                Registered = new(),
                ProfileGivenName = "Given",
                ProfileFamilyName = "Family",
                IdentityKey = ByteString.CopyFrom(Convert.FromHexString("05cdcbb178067f0ddfd258bb21d006e0aa9c7ab132d9fb5e8b027de07d947f9d0c")),
                IdentityState = IdentityState.Verified,
                Nickname = new Contact.Types.Name { Given = "Given", Family = "Family" },
                SharedName = new Contact.Types.Name { Given = "First", Family = "Last" },
            },
        };
        modify(recipient.Contact);
        var rules = new RecipientRules();
        if (expected is null)
        {
            rules.Add(recipient);
            Assert.IsNotNull(rules.Find(recipient.Id), name);
        }
        else
        {
            var error = Assert.ThrowsExactly<BackupException>(() => rules.Add(recipient), name);
            Assert.AreEqual(BackupError.BackupValidation, error.Error, name);
            StringAssert.Contains(error.Message, expected, name);
        }
    }
}
