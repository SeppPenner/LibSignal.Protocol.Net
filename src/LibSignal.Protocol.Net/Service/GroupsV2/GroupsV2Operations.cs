// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Operations.java,
// ClientZkOperations.java, GroupCandidate.java, DecryptChangeVerificationMode.kt, DecryptedGroupResponse.kt,
// ReceivedGroupSendEndorsements.kt and GroupSendEndorsements.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using LibSignal.ZkGroup;

namespace LibSignal.Service.GroupsV2;

/// <summary>Client operations using the configured public zkgroup server parameters.</summary>
/// <param name="ServerPublicParams">The trusted service's public parameters.</param>
public sealed record ClientZkOperations(ServerPublicParams ServerPublicParams)
{
    /// <summary>Creates a randomized group authentication presentation.</summary>
    public AuthCredentialPresentation PresentAuth(AuthCredentialWithPni credential, GroupSecretParams group) =>
        credential.Present(ServerPublicParams, group, RandomNumberGenerator.GetBytes(32));

    /// <summary>Creates a group-specific presentation of a profile key credential.</summary>
    public ProfileKeyCredentialPresentation PresentProfile(ExpiringProfileKeyCredential credential, GroupSecretParams group) =>
        credential.Present(ServerPublicParams, group, RandomNumberGenerator.GetBytes(32));

    /// <summary>Creates a randomized receipt presentation.</summary>
    public ReceiptCredentialPresentation PresentReceipt(ReceiptCredential credential) =>
        credential.Present(ServerPublicParams, RandomNumberGenerator.GetBytes(32));
}

/// <summary>A group candidate with an optional credential for direct membership.</summary>
/// <param name="ServiceId">The identifier of the proposed member or invitee.</param>
/// <param name="Credential">The profile credential if the candidate can be added directly.</param>
public sealed record GroupCandidate(ServiceId ServiceId, ExpiringProfileKeyCredential? Credential = null)
{
    /// <summary>Returns the profile key credential required for direct membership.</summary>
    public ExpiringProfileKeyCredential RequireCredential() =>
        Credential ?? throw new InvalidOperationException("The candidate has no profile key credential.");

    /// <summary>Checks whether the candidate has an unexpired credential at the supplied time.</summary>
    public bool HasValidCredential(TimeProvider? timeProvider = null)
    {
        long now = (timeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
        return Credential is { } credential && (now < 0 || (ulong)now < credential.ExpirationTime);
    }

    /// <summary>Returns the candidate as an invitee without a profile key credential.</summary>
    public GroupCandidate WithoutCredential() => Credential is null ? this : this with { Credential = null };

    /// <summary>Returns the candidate with the supplied profile key credential.</summary>
    public GroupCandidate WithCredential(ExpiringProfileKeyCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return this with { Credential = credential };
    }

    /// <summary>Compares candidates by service identifier.</summary>
    public bool Equals(GroupCandidate? other) => other is not null && ServiceId == other.ServiceId;

    /// <summary>Returns the hash of the candidate's service identifier.</summary>
    public override int GetHashCode() => ServiceId.GetHashCode();
}

/// <summary>The encrypted state and optional avatar for creating a group.</summary>
/// <param name="SecretParams">The group's secret parameters.</param>
/// <param name="State">The initial group state prepared for the service.</param>
/// <param name="Avatar">The optional plaintext avatar to upload when creating the group.</param>
public sealed record NewGroup(GroupSecretParams SecretParams, Group State, ByteString? Avatar);

/// <summary>A group state and the optional server-issued endorsement response.</summary>
/// <param name="Group">The decrypted group state.</param>
/// <param name="Endorsements">The response used to receive endorsements for the state's members.</param>
public sealed record DecryptedGroupResponse(DecryptedGroup Group, GroupSendEndorsementsResponse? Endorsements);

/// <summary>Verified endorsements indexed by member ACI.</summary>
/// <param name="Expiration">The shared expiration in Unix epoch seconds.</param>
/// <param name="Members">The endorsement for each member.</param>
public sealed record ReceivedGroupSendEndorsements(ulong Expiration, IReadOnlyDictionary<Aci, GroupSendEndorsement> Members);

/// <summary>Creates sealed sender authorization using verified group membership endorsements.</summary>
/// <param name="Received">The verified endorsements of the group's members.</param>
/// <param name="Certificate">The sender certificate for encrypting the content.</param>
/// <param name="SecretParams">The secret parameters of the group that issued the endorsements.</param>
public sealed record GroupSendEndorsements(ReceivedGroupSendEndorsements Received, SenderCertificate Certificate,
    GroupSecretParams SecretParams)
{
    /// <summary>Combines the endorsements for the exact accounts in a multi-recipient request.</summary>
    public GroupSendFullToken ToFullToken(IEnumerable<ServiceId> recipients) =>
        GroupSendEndorsement.Combine(recipients.Select(recipient =>
            recipient.AsAci() is { } aci && Received.Members.TryGetValue(aci, out var endorsement)
                ? endorsement : throw new InvalidDataException("A recipient is missing a group send endorsement.")))
            .ToToken(SecretParams).ToFullToken(Received.Expiration);

    /// <summary>Creates access for a sender-key distribution to one group member.</summary>
    public SealedSenderAccess? ForIndividual(ServiceId recipient) =>
        recipient.AsAci() is { } aci && Received.Members.TryGetValue(aci, out var endorsement)
            ? SealedSenderAccess.ForGroup(Certificate, endorsement.ToToken(SecretParams).ToFullToken(Received.Expiration)) : null;

    /// <summary>Creates access for a fan-out request to the exact set of recipients.</summary>
    public SealedSenderAccess ForGroup(IEnumerable<ServiceId> recipients) =>
        SealedSenderAccess.ForGroup(Certificate, ToFullToken(recipients));
}

/// <summary>Creates group state and supplies group-specific operations over it.</summary>
public sealed partial class GroupsV2Operations(ClientZkOperations clientZkOperations, int maxGroupSize)
{
    /// <summary>The highest group change epoch this implementation understands.</summary>
    public const int HighestKnownEpoch = 7;

    /// <summary>Creates an operation context for one group's secret parameters.</summary>
    public GroupOperations ForGroup(GroupSecretParams group) => new(group, clientZkOperations, maxGroupSize);

    /// <summary>Creates an initial group with the local account as administrator and remaining candidates as members or invitees.</summary>
    public NewGroup CreateNewGroup(GroupSecretParams group, string title, GroupCandidate self,
        IReadOnlyCollection<GroupCandidate> members, Member.Types.Role role = Member.Types.Role.Default, uint disappearingTimer = 0,
        ByteString? avatar = null)
    {
        if (members.Any(candidate => candidate.ServiceId == self.ServiceId))
            throw new ArgumentException("The candidate list must exclude the local administrator.", nameof(members));
        if (self.Credential is not { } credential)
            throw new ArgumentException("The local administrator requires a profile key credential.", nameof(self));

        var operations = ForGroup(group);
        var state = new Group
        {
            PublicKey = ByteString.CopyFrom(group.GetPublicParams().Serialize()),
            Title = operations.EncryptTitle(title),
            DisappearingMessagesTimer = operations.EncryptTimer(disappearingTimer),
            AccessControl = new AccessControl
            {
                Attributes = AccessControl.Types.AccessRequired.Member,
                Members = AccessControl.Types.AccessRequired.Member
            }
        };
        state.Members.Add(operations.CreateMember(self.ServiceId, credential, Member.Types.Role.Administrator));
        foreach (var member in members)
        {
            if (member.Credential is { } memberCredential)
                state.Members.Add(operations.CreateMember(member.ServiceId, memberCredential, role));
            else
                state.MembersPendingProfileKey.Add(operations.CreateInvitee(member.ServiceId, role));
        }
        return new(group, state, avatar);
    }

    /// <summary>Builds and opens group state and signed changes using its secret parameters.</summary>
    public sealed partial class GroupOperations
    {
        private readonly GroupSecretParams group;
        private readonly ClientZkOperations zk;
        private readonly int maxGroupSize;

        internal GroupOperations(GroupSecretParams group, ClientZkOperations zk, int maxGroupSize) =>
            (this.group, this.zk, this.maxGroupSize) = (group, zk, maxGroupSize);

        /// <summary>Decrypts group attributes, members, invitees, requests and bans.</summary>
        public DecryptedGroup DecryptGroup(Group state)
        {
            var value = new DecryptedGroup
            {
                Title = DecryptAttribute(state.Title).Title.Trim(),
                Description = DecryptAttribute(state.Description).DescriptionText.Trim(),
                Avatar = state.AvatarUrl,
                AccessControl = state.AccessControl?.Clone(),
                Revision = state.Version,
                DisappearingMessagesTimer = new DecryptedTimer { Duration = DecryptAttribute(state.DisappearingMessagesTimer).DisappearingMessagesDuration },
                InviteLinkPassword = state.InviteLinkPassword,
                IsAnnouncementGroup = Enabled(state.AnnouncementsOnly),
                Terminated = state.Terminated
            };
            value.Members.Add(state.Members.Select(DecryptMember));
            value.PendingMembers.Add(state.MembersPendingProfileKey.Select(member => DecryptPending(member, normalizeRole: true)));
            value.RequestingMembers.Add(state.MembersPendingAdminApproval.Select(DecryptRequesting));
            value.BannedMembers.Add(state.MembersBanned.Select(DecryptBan));
            return value;
        }

        /// <summary>Decrypts group state and parses its optional endorsement response.</summary>
        public DecryptedGroupResponse DecryptGroup(GroupResponse response) =>
            new(DecryptGroup(response.Group ?? throw new InvalidDataException("The group response has no state.")),
                ParseEndorsements(response.GroupSendEndorsementsResponse));

        /// <summary>Decrypts the public-facing attributes returned when joining through an invite.</summary>
        public DecryptedGroupJoinInfo DecryptJoinInfo(GroupJoinInfo value) => new()
        {
            Title = DecryptAttribute(value.Title).Title.Trim(),
            Description = DecryptAttribute(value.Description).DescriptionText.Trim(),
            Avatar = value.Avatar,
            MemberCount = value.MemberCount,
            AddFromInviteLink = value.AddFromInviteLink,
            Revision = value.Version,
            PendingAdminApproval = value.PendingAdminApproval
        };

        /// <summary>Encrypts an avatar using the group attribute wire format.</summary>
        public ByteString EncryptAvatar(ByteString avatar) => EncryptAttribute(new GroupAttributeBlob { Avatar = avatar });

        /// <summary>Decrypts an avatar, returning an empty value for absent or invalid ciphertext.</summary>
        public ByteString DecryptAvatar(ByteString ciphertext) => DecryptAttribute(ciphertext).Avatar;

        /// <summary>Encrypts a typed group member or invitee identifier.</summary>
        public ByteString EncryptServiceId(ServiceId id) => ByteString.CopyFrom(group.EncryptServiceId(id).Serialize());

        /// <summary>Verifies endorsements against the ordered members of the decrypted state.</summary>
        public ReceivedGroupSendEndorsements? ReceiveEndorsements(Aci self, DecryptedGroup state,
            GroupSendEndorsementsResponse? response, DateTimeOffset now)
        {
            if (response is null)
                return null;
            var members = state.Members.Select(member => Aci.ParseBinary(member.AciBytes.Span) ??
                throw new InvalidDataException("Invalid decrypted group member identifier.")).ToArray();
            if (!members.Contains(self))
                return null;
            try
            {
                var endorsements = response.ReceiveWithServiceIds(members.Select(member => member.ToServiceId()), group,
                    zk.ServerPublicParams.GetEndorsementPublicKey(), checked((ulong)now.ToUnixTimeSeconds()));
                return new(response.Expiration, new ReadOnlyDictionary<Aci, GroupSendEndorsement>(
                    members.Zip(endorsements).ToDictionary(pair => pair.First, pair => pair.Second)));
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        internal static GroupSendEndorsementsResponse? ParseEndorsements(ByteString bytes) => bytes.IsEmpty
            ? null : GroupSendEndorsementsResponse.Deserialize(bytes.Span);

        internal ByteString EncryptTitle(string title) => EncryptAttribute(new GroupAttributeBlob { Title = title });

        internal ByteString EncryptTimer(uint duration) => EncryptAttribute(new GroupAttributeBlob { DisappearingMessagesDuration = duration });

        internal Member CreateMember(ServiceId serviceId, ExpiringProfileKeyCredential credential, Member.Types.Role role)
        {
            if (serviceId != credential.Aci.ToServiceId())
                throw new ArgumentException("The profile credential belongs to a different candidate.", nameof(credential));
            return new Member { Role = role, Presentation = Present(credential) };
        }

        internal MemberPendingProfileKey CreateInvitee(ServiceId id, Member.Types.Role role) =>
            new() { Member = new Member { Role = role, UserId = EncryptServiceId(id) } };

        private ByteString Present(ExpiringProfileKeyCredential credential) =>
            ByteString.CopyFrom(zk.PresentProfile(credential, group).Serialize());

        private ByteString EncryptAttribute(GroupAttributeBlob blob) =>
            ByteString.CopyFrom(group.EncryptBlobWithPadding(blob.ToByteArray(), 0, RandomNumberGenerator.GetBytes(32)));

        private GroupAttributeBlob DecryptAttribute(ByteString ciphertext)
        {
            if (ciphertext.Length < 29)
                return new();
            try
            {
                return GroupAttributeBlob.Parser.ParseFrom(group.DecryptBlobWithPadding(ciphertext.Span));
            }
            catch (Exception error) when (error is CryptographicException or InvalidProtocolBufferException)
            {
                return new();
            }
        }

        private ByteString EncryptLabel(string? value) => string.IsNullOrEmpty(value) ? ByteString.Empty :
            ByteString.CopyFrom(group.EncryptBlobWithPadding(Encoding.UTF8.GetBytes(value), 0, RandomNumberGenerator.GetBytes(32)));

        private string DecryptLabel(ByteString value)
        {
            if (value.IsEmpty)
                return "";
            try
            {
                return Encoding.UTF8.GetString(group.DecryptBlobWithPadding(value.Span));
            }
            catch (CryptographicException)
            {
                return "";
            }
        }

        private DecryptedMember DecryptMember(Member member)
        {
            var (aci, profile) = DecryptProfile(member.UserId, member.ProfileKey, member.Presentation);
            return new()
            {
                AciBytes = ByteString.CopyFrom(aci.ToBinary()), ProfileKey = profile, Role = member.Role,
                JoinedAtRevision = member.JoinedAtVersion, LabelEmoji = DecryptLabel(member.LabelEmoji),
                LabelString = DecryptLabel(member.LabelString)
            };
        }

        private DecryptedPendingMember DecryptPending(MemberPendingProfileKey pending, bool normalizeRole)
        {
            var member = pending.Member ?? throw new InvalidDataException("An invite is missing its member.");
            return new()
            {
                ServiceIdBytes = TryDecryptServiceId(member.UserId),
                ServiceIdCipherText = member.UserId,
                AddedByAci = DecryptAciBytes(pending.AddedByUserId),
                Role = normalizeRole && member.Role is not (Member.Types.Role.Default or Member.Types.Role.Administrator)
                    ? Member.Types.Role.Default : member.Role,
                Timestamp = pending.Timestamp
            };
        }

        private DecryptedRequestingMember DecryptRequesting(MemberPendingAdminApproval member)
        {
            var (aci, profile) = DecryptProfile(member.UserId, member.ProfileKey, member.Presentation);
            return new()
            {
                AciBytes = ByteString.CopyFrom(aci.ToBinary()), ProfileKey = profile,
                Timestamp = member.Presentation.IsEmpty ? member.Timestamp : 0
            };
        }

        private DecryptedBannedMember DecryptBan(MemberBanned ban) =>
            new() { ServiceIdBytes = DecryptServiceIdBytes(ban.UserId), Timestamp = ban.Timestamp };

        private (Aci Aci, ByteString Profile) DecryptProfile(ByteString user, ByteString key, ByteString presentation)
        {
            if (!presentation.IsEmpty)
            {
                var proof = ProfileKeyCredentialPresentation.Deserialize(presentation.Span);
                var aci = RequireAci(group.DecryptServiceId(proof.UidCiphertext));
                return (aci, ByteString.CopyFrom(group.DecryptProfileKey(proof.ProfileKeyCiphertext, aci).Serialize()));
            }
            var member = RequireAci(DecryptServiceId(user));
            return (member, ByteString.CopyFrom(group.DecryptProfileKey(ProfileKeyCiphertext.Deserialize(key.Span), member).Serialize()));
        }

        private ServiceId DecryptServiceId(ByteString id) => group.DecryptServiceId(UuidCiphertext.Deserialize(id.Span));

        private ByteString DecryptServiceIdBytes(ByteString id) => ByteString.CopyFrom(DecryptServiceId(id).ToBinary());

        private ByteString DecryptAciBytes(ByteString id) => ByteString.CopyFrom(RequireAci(DecryptServiceId(id)).ToBinary());

        private ByteString TryDecryptServiceId(ByteString id)
        {
            try
            {
                return DecryptServiceIdBytes(id);
            }
            catch (Exception error) when (error is FormatException or CryptographicException or ArgumentException)
            {
                return ByteString.CopyFrom(new Aci(Guid.Empty).ToBinary());
            }
        }

        private static Aci RequireAci(ServiceId id) => id.AsAci() ??
            throw new InvalidDataException("A group member must have an ACI.");

        private static EnabledState Enabled(bool active) => active ? EnabledState.Enabled : EnabledState.Disabled;
    }
}
