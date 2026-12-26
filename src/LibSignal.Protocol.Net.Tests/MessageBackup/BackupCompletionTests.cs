// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.MessageBackup.Backup;
using LibSignal.MessageBackup.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.MessageBackup.Tests;

/// <summary>Checks frame identity, completion and retained ordering in the upstream backup state.</summary>
[TestClass]
public sealed class BackupCompletionTests
{
    private const ulong ReferenceTime = (2024UL - 1970) * 365 * 24 * 60 * 60 * 1000;
    private const ulong SelfId = 1_111_111_111;
    private const ulong ContactId = 123_456_789;
    private const ulong ChatId = 22_222;

    /// <summary>Checks duplicate, zero and missing IDs under both backup processing modes.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void FrameIdentity(bool retain)
    {
        var partial = Empty(retain);
        AssertError(() => partial.Add(new Frame { Chat = Chat() }), BackupError.BackupValidation,
            $"chat frame ChatId({ChatId}) error: no record for RecipientId({ContactId})");
        AddAccount(partial);
        AssertError(() => partial.Add(new Frame { Recipient = Contact(0) }), BackupError.BackupValidation,
            "recipient RecipientId(0) error: 0 is not a valid recipient ID");
        partial.Add(new Frame { Recipient = Contact(ContactId) });
        AssertError(() => partial.Add(new Frame { Chat = new Chat { Id = 0, RecipientId = ContactId } }), BackupError.BackupValidation,
            "chat frame ChatId(0) error: 0 is not a valid chat ID");
        partial.Add(new Frame { Recipient = Self() });
        AssertError(() => partial.Add(new Frame { Recipient = Self() }), BackupError.BackupValidation,
            $"recipient RecipientId({SelfId}) error: multiple frames with the same ID");

        AssertError(() => partial.Add(new Frame { ChatItem = ChatItem() }), BackupError.BackupValidation,
            $"chat frame ChatId({ChatId}) error: chat item {ReferenceTime}: no record for chat");
        partial.Add(new Frame { Chat = Chat() });
        partial.Add(new Frame { ChatItem = ChatItem() });
        AssertError(() => partial.Add(new Frame { Chat = Chat() }), BackupError.BackupValidation,
            $"chat frame ChatId({ChatId}) error: multiple records with the same ID");
        var wrongAuthor = ChatItem();
        wrongAuthor.AuthorId = SelfId + 1;
        AssertError(() => partial.Add(new Frame { ChatItem = wrongAuthor }), BackupError.BackupValidation,
            $"chat frame ChatId({ChatId}) error: chat item {ReferenceTime}: no record for chat item author RecipientId({SelfId + 1})");
        Assert.AreEqual(retain, partial.Complete() is not null);
    }

    /// <summary>Requires one account frame and a Self recipient during backup completion.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void AccountAndSelfCompletion(bool retain)
    {
        var state = Empty(retain);
        AssertError(() => state.Complete(), BackupError.BackupCompletion, "no AccountData frames found");
        AddAccount(state);
        AssertError(() => AddAccount(state), BackupError.BackupValidation, "multiple AccountData frames found");
        AssertError(() => state.Complete(), BackupError.BackupCompletion, "no Self recipient found");
        state.Add(new Frame { Recipient = Self() });
        Assert.AreEqual(retain, state.Complete() is not null);
    }

    /// <summary>Deduplicates contact identifiers while keeping the ACI and PNI namespaces independent.</summary>
    [TestMethod]
    [DataRow(false, "ACI", "have the same ACI")]
    [DataRow(true, "ACI", "have the same ACI")]
    [DataRow(false, "PNI", "have the same PNI")]
    [DataRow(true, "PNI", "have the same PNI")]
    [DataRow(false, "phone", "have the same phone number")]
    [DataRow(true, "phone", "have the same phone number")]
    [DataRow(false, "username", "have the same username")]
    [DataRow(true, "username", "have the same username")]
    [DataRow(false, "namespace", null)]
    [DataRow(true, "namespace", null)]
    public void ContactIdentifiers(bool retain, string identifier, string? error)
    {
        var state = Empty(retain);
        AddAccount(state);
        var first = Contact(10);
        var second = Contact(20);
        second.Contact.Aci = Repeat(0xbb, 16);
        switch (identifier)
        {
            case "ACI": second.Contact.Aci = first.Contact.Aci; break;
            case "PNI": first.Contact.Pni = second.Contact.Pni = Repeat(0xba, 16); break;
            case "phone": first.Contact.E164 = second.Contact.E164 = 16_505_550_101; break;
            case "username": first.Contact.Username = second.Contact.Username = "duplicate.1234"; break;
            case "namespace":
                second.Contact.Pni = first.Contact.Aci;
                state.Add(new Frame { Recipient = Self() });
                break;
        }
        state.Add(new Frame { Recipient = first });
        state.Add(new Frame { Recipient = second });
        if (error is null)
            Assert.AreEqual(retain, state.Complete() is not null);
        else
            AssertError(() => state.Complete(), BackupError.BackupCompletion, $"RecipientId(10) and RecipientId(20) {error}");
    }

    /// <summary>Rejects duplicate non-contact destination identities at completion in both modes.</summary>
    [TestMethod]
    [DataRow(false, "Group", "have the same group master key")]
    [DataRow(true, "Group", "have the same group master key")]
    [DataRow(false, "DistributionList", "have the same distribution list ID")]
    [DataRow(true, "DistributionList", "have the same distribution list ID")]
    [DataRow(false, "CallLink", "have the same call link root key")]
    [DataRow(true, "CallLink", "have the same call link root key")]
    [DataRow(false, "Self", "both represent the Self recipient")]
    [DataRow(true, "Self", "both represent the Self recipient")]
    [DataRow(false, "ReleaseNotes", "both represent the release notes channel")]
    [DataRow(true, "ReleaseNotes", "both represent the release notes channel")]
    [DataRow(false, "DeletedContact", "both represent the deleted contact placeholder")]
    [DataRow(true, "DeletedContact", "both represent the deleted contact placeholder")]
    public void NonContactIdentifiers(bool retain, string destination, string error)
    {
        var state = Empty(retain);
        AddAccount(state);
        state.Add(new Frame { Recipient = Contact(ContactId) });
        var first = new Recipient { Id = 10 };
        switch (destination)
        {
            case "Group": first.Group = new Group { MasterKey = Repeat(0x47, 32), Snapshot = new() }; break;
            case "DistributionList":
                first.DistributionList = new DistributionListItem
                {
                    DistributionId = Repeat(0, 16), DistributionList = new DistributionList
                    { PrivacyMode = DistributionList.Types.PrivacyMode.AllExcept, MemberRecipientIds = { ContactId } },
                };
                break;
            case "CallLink":
                first.CallLink = new CallLink
                {
                    RootKey = Repeat((byte)'R', 16), AdminKey = ByteString.CopyFromUtf8("A"),
                    ExpirationMs = ReferenceTime, Restrictions = CallLink.Types.Restrictions.None,
                };
                break;
            case "Self": first.Self = new Self(); break;
            case "ReleaseNotes": first.ReleaseNotes = new ReleaseNotes(); break;
            case "DeletedContact": first.DeletedContact = new DeletedContact(); break;
        }
        state.Add(new Frame { Recipient = first });
        var second = first.Clone();
        second.Id = 20;
        state.Add(new Frame { Recipient = second });
        AssertError(() => state.Complete(), BackupError.BackupCompletion, $"RecipientId(10) and RecipientId(20) {error}");
    }

    /// <summary>Retains the original global item order across two interleaved group chats.</summary>
    [TestMethod]
    public void GlobalChatItemOrder()
    {
        var state = Empty(true);
        AddAccount(state);
        state.Add(new Frame { Recipient = Self() });
        state.Add(new Frame { Recipient = Contact(ContactId) });
        state.Add(new Frame { Recipient = new Recipient { Id = 200, Group = new Group { MasterKey = Repeat(0x47, 32), Snapshot = new() } } });
        for (ulong id = 1; id <= 2; id++)
            state.Add(new Frame { Chat = new Chat { Id = id, RecipientId = 200 } });
        for (int iteration = 0; iteration < 3; iteration++)
        {
            for (ulong id = 1; id <= 2; id++)
            {
                var item = ChatItem();
                item.ChatId = id;
                state.Add(new Frame { ChatItem = item });
            }
        }
        using var comparable = JsonDocument.Parse(state.Complete()!);
        var chats = comparable.RootElement.GetProperty("chats");
        Assert.AreEqual(2, chats.GetArrayLength());
        CollectionAssert.AreEqual(new ulong[] { 0, 2, 4 }, Orders(chats[0]));
        CollectionAssert.AreEqual(new ulong[] { 1, 3, 5 }, Orders(chats[1]));

        static ulong[] Orders(JsonElement chat) => chat.GetProperty("items").EnumerateArray()
            .Select(item => item.GetProperty("total_chat_item_order_index").GetUInt64()).ToArray();
    }

    /// <summary>Stores an installed and hidden sticker pack under their distinct IDs.</summary>
    [TestMethod]
    public void DistinctStickerPacks()
    {
        var state = Empty(true);
        AddAccount(state);
        state.Add(new Frame { Recipient = Self() });
        state.Add(new Frame { InstalledStickerPack = new StickerPack { PackId = Repeat(0x22, 16), PackKey = Repeat(0x11, 32) } });
        state.Add(new Frame { HiddenStickerPack = new StickerPack { PackId = Repeat(0x33, 16), PackKey = Repeat(0x11, 32) } });
        using var comparable = JsonDocument.Parse(state.Complete()!);
        AssertPack("sticker_packs", '2');
        AssertPack("hidden_sticker_packs", '3');

        void AssertPack(string field, char id)
        {
            var packs = comparable.RootElement.GetProperty(field);
            Assert.AreEqual(1, packs.GetArrayLength());
            Assert.AreEqual(new string(id, 32), packs[0][0].GetString());
            Assert.AreEqual(new string('1', 64), packs[0][1].GetProperty("key").GetString());
        }
    }

    /// <summary>Rejects a second favorite sticker list after the populated fixture.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void RepeatedFavoriteStickerList(bool retain)
    {
        var state = Empty(retain);
        var list = new FavoriteStickerList();
        for (uint id = 1; id <= 2; id++)
            list.FavoriteSticker.Add(new FavoriteStickerList.Types.FavoriteSticker
            { PackId = Repeat(0x22, 16), PackKey = Repeat(0x11, 32), StickerId = id, FavoritedAtTimestamp = ReferenceTime });
        state.Add(new Frame { FavoriteStickerList = list });
        AssertError(() => state.Add(new Frame { FavoriteStickerList = new FavoriteStickerList() }),
            BackupError.BackupValidation, "multiple FavoriteStickerList frames found");
    }

    private static BackupState Empty(bool retain) => new(new BackupInfo { MediaRootBackupKey = Repeat(0, 32) }, BackupPurpose.RemoteBackup, retain);

    private static void AddAccount(BackupState state) => state.Add(new Frame { Account = BackupAccountPermutationTests.MakeAccount() });

    private static Recipient Self() => new() { Id = SelfId, Self = new Self() };

    private static Recipient Contact(ulong id) => new() { Id = id, Contact = new Contact { Aci = Repeat(0xaa, 16), Registered = new() } };

    private static Chat Chat() => new() { Id = ChatId, RecipientId = ContactId };

    private static ChatItem ChatItem() => new()
    {
        ChatId = ChatId, AuthorId = ContactId, DateSent = ReferenceTime, ExpireStartDate = ReferenceTime,
        ExpiresInMs = 86_400_000, Incoming = new() { DateReceived = ReferenceTime, DateServerSent = ReferenceTime },
        PinDetails = new() { PinnedAtTimestamp = ReferenceTime, PinExpiresAtTimestamp = ReferenceTime + 1 },
        StandardMessage = new StandardMessage { Text = new Text { Body = "test message text" } },
    };

    private static ByteString Repeat(byte value, int count) => ByteString.CopyFrom(Enumerable.Repeat(value, count).ToArray());

    private static void AssertError(Action run, BackupError expected, string message)
    {
        var error = Assert.ThrowsExactly<BackupException>(run);
        Assert.AreEqual(expected, error.Error);
        Assert.AreEqual(message, error.Message);
    }
}
