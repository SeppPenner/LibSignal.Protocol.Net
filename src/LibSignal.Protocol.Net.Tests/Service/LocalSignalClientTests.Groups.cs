// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Buffers.Text;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Messages;
using LibSignal.Service.MockServer;
using LibSignal.Service.Proto.Groups;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Access = LibSignal.Service.Proto.Groups.AccessControl.Types.AccessRequired;
using Role = LibSignal.Service.Proto.Groups.Member.Types.Role;

namespace LibSignal.Protocol.Net.Tests.Service;

public sealed partial class LocalSignalClientTests
{
    /// <summary>Creates a group, processes an invitation and a link join, and delivers a sender-key message to both members.</summary>
    [TestMethod]
    public async Task JoinsAndMessagesGroupOverLoopback()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        await using var server = await LocalSignalServer.StartAsync(token);
        await using var alice = await Client.RegisterAsync(server, "+12025550101", token);
        await using var bob = await Client.RegisterAsync(server, "+12025550102", token);
        await using var carol = await Client.RegisterAsync(server, "+12025550103", token);
        var aliceProfile = await PrepareProfileAsync(alice, "Alice", token);
        var bobProfile = await PrepareProfileAsync(bob, "Bob", token);
        var carolProfile = await PrepareProfileAsync(carol, "Carol", token);

        var group = GroupSecretParams.Generate();
        var groupOperations = new GroupsV2Operations(new ClientZkOperations(server.ZkGroupPublicParams), 32);
        var operations = groupOperations.ForGroup(group);
        var now = DateTimeOffset.UtcNow;
        var aliceAuth = await AuthorizeAsync(alice, group, now, token);
        var created = await alice.Groups.CreateGroupAsync(
            groupOperations.CreateNewGroup(group, "Loopback group", new(alice.Id, aliceProfile), [new(bob.Id)]),
            aliceAuth, token);
        Assert.AreEqual("Loopback group", created.Group.Title);
        Assert.AreEqual(Role.Administrator, created.Group.FindMember(alice.Stores.Aci)?.Role);
        Assert.IsNotNull(created.Group.FindPending(bob.Id));
        Assert.AreEqual(0u, server.GetGroupRevision(group.GetPublicParams()));

        var bobAuth = await AuthorizeAsync(bob, group, now, token);
        var accept = operations.AcceptInvite(bobProfile);
        accept.Version = 1;
        var accepted = await bob.Groups.PatchAsync(group, accept, bobAuth, cancellationToken: token);
        Assert.IsNotNull(accepted);
        Assert.AreEqual(bob.Id, DecryptedGroupUtil.GetEditor(accepted));
        Assert.HasCount(1, accepted.PromotePendingMembers);

        var password = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(16));
        var enable = GroupsV2Operations.GroupOperations.ModifyInviteLink(password, Access.Any);
        enable.Version = 2;
        var enabled = await alice.Groups.PatchAsync(group, enable, aliceAuth, cancellationToken: token);
        Assert.IsNotNull(enabled);
        Assert.AreEqual(password, enabled.NewInviteLinkPassword);

        var invite = new GroupInviteLink
        {
            ContentsV1 = new() { GroupMasterKey = ByteString.CopyFrom(group.MasterKey.Serialize()), InviteLinkPassword = password }
        };
        var link = new Uri("https://signal.group/#" + Base64Url.EncodeToString(invite.ToByteArray()));
        var linkContents = GroupInviteLink.Parser.ParseFrom(Base64Url.DecodeFromChars(link.Fragment.AsSpan(1))).ContentsV1;
        var joinedGroup = GroupSecretParams.DeriveFromMasterKey(new GroupMasterKey(linkContents.GroupMasterKey.Span));
        var carolAuth = await AuthorizeAsync(carol, joinedGroup, now, token);
        var info = await carol.Groups.GetJoinInfoAsync(joinedGroup, carolAuth, linkContents.InviteLinkPassword.Memory, token);
        Assert.AreEqual("Loopback group", info.Title);
        Assert.AreEqual(2u, info.MemberCount);
        var join = groupOperations.ForGroup(joinedGroup).JoinDirect(carolProfile);
        join.Version = info.Revision + 1;
        var joined = await carol.Groups.PatchAsync(joinedGroup, join, carolAuth, linkContents.InviteLinkPassword.Memory, token);
        Assert.IsNotNull(joined);
        Assert.AreEqual(carol.Id, DecryptedGroupUtil.GetEditor(joined));

        var role = operations.ModifyMemberRole(bob.Stores.Aci, Role.Administrator);
        role.Version = 4;
        var promoted = await alice.Groups.PatchAsync(group, role, aliceAuth, cancellationToken: token);
        Assert.IsNotNull(promoted);
        Assert.AreEqual(4u, promoted.Revision);
        var snapshot = await alice.Groups.GetGroupAsync(group, aliceAuth, token);
        Assert.AreEqual(Role.Administrator, snapshot.Group.FindMember(bob.Stores.Aci)?.Role);
        Assert.IsNotNull(snapshot.Group.FindMember(carol.Stores.Aci));
        Assert.IsEmpty(snapshot.Group.PendingMembers);
        Assert.AreEqual(4u, server.GetGroupRevision(group.GetPublicParams()));
        var history = await bob.Groups.GetHistoryAsync(group, 1, true, 0, bobAuth, token);
        CollectionAssert.AreEqual(new uint[] { 1, 2, 3, 4 }, history.Changes.Select(entry => entry.Revision).ToArray());

        var received = operations.ReceiveEndorsements(alice.Stores.Aci, snapshot.Group, snapshot.Endorsements, now);
        Assert.IsNotNull(received);
        var endorsements = new GroupSendEndorsements(received, alice.Certificate, group);
        var distributionId = Guid.NewGuid();
        var recipients = new[] { bob.Id, carol.Id };
        ulong timestamp = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var message = new SignalServiceDataMessage
        {
            Timestamp = timestamp,
            Body = "One encrypted group message",
            GroupContext = new(group.MasterKey, snapshot.Group.Revision)
        };
        var result = await alice.Sender.SendGroupDataAsync(distributionId, recipients, message, endorsements, cancellationToken: token);
        Assert.HasCount(2, result.OfType<SendMessageResult.Success>().ToArray());
        Assert.AreEqual(1, server.MultiRecipientRequests);
        foreach (var target in new[] { bob, carol })
        {
            Assert.AreEqual(2, server.PendingDeliveries(target.Id, target.Device));
            Assert.IsTrue((await target.ReceiveAsync(token)).Content.HasSenderKeyDistributionMessage);
            var delivered = await target.ReceiveAsync(token);
            Assert.AreEqual(message.Body, delivered.Content.DataMessage.Body);
            Assert.AreEqual(message.GroupContext.Revision, delivered.Content.DataMessage.GroupV2.Revision);
            Assert.AreEqual(CiphertextMessageType.SenderKey, delivered.Metadata.EnvelopeMetadata.CiphertextMessageType);
            Assert.IsTrue(delivered.Metadata.EnvelopeMetadata.SealedSender);
            Assert.AreEqual(0, server.PendingDeliveries(target.Id, target.Device));
        }
    }

    private static async Task<ExpiringProfileKeyCredential> PrepareProfileAsync(Client client, string name, CancellationToken token)
    {
        var key = client.LinkAccount.ProfileKey;
        await client.Account.SetProfileAsync(client.Stores.Aci, key, new(name, null, null, null, false, []),
            cancellationToken: token);
        var profile = await client.Account.GetProfileAsync(client.Stores.Aci, key, requestCredential: true, cancellationToken: token);
        Assert.IsNotNull(profile.Credential);
        return profile.Credential;
    }

    private static async Task<GroupsV2AuthorizationString> AuthorizeAsync(Client client, GroupSecretParams group,
        DateTimeOffset now, CancellationToken token)
    {
        var credentials = await client.Groups.GetCredentialsAsync(now, token);
        return client.Groups.Authorize(group, client.Stores.Aci, client.Stores.Pni, [], now, credentials);
    }
}
