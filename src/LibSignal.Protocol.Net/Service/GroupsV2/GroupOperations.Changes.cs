// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Operations.java
// and DecryptChangeVerificationMode.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using LibSignal.ZkGroup;
using Actions = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions;
using Change = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions.Types;
using Access = LibSignal.Service.Proto.Groups.AccessControl.Types.AccessRequired;
using Role = LibSignal.Service.Proto.Groups.Member.Types.Role;

namespace LibSignal.Service.GroupsV2;

public sealed partial class GroupsV2Operations
{
    public sealed partial class GroupOperations
    {
        /// <summary>Creates an encrypted change to the group's title.</summary>
        public Actions ModifyTitle(string title) => new() { ModifyTitle = new Change.ModifyTitleAction { Title = EncryptTitle(title) } };

        /// <summary>Creates an encrypted change to the group's description.</summary>
        public Actions ModifyDescription(string description) => new()
        {
            ModifyDescription = new Change.ModifyDescriptionAction
            {
                Description = EncryptAttribute(new GroupAttributeBlob { DescriptionText = description })
            }
        };

        /// <summary>Creates a change to the group's uploaded avatar key.</summary>
        public static Actions ModifyAvatar(string avatarKey) => new() { ModifyAvatar = new Change.ModifyAvatarAction { Avatar = avatarKey } };

        /// <summary>Creates an encrypted change to the disappearing message duration.</summary>
        public Actions ModifyTimer(uint duration) => new()
        {
            ModifyDisappearingMessageTimer = new Change.ModifyDisappearingMessageTimerAction { Timer = EncryptTimer(duration) }
        };

        /// <summary>Creates a change to any of the four group access controls supplied by the caller.</summary>
        public static Actions ModifyAccess(Access? attributes = null, Access? members = null,
            Access? joinByLink = null, Access? label = null) => new()
        {
            ModifyAttributesAccess = attributes is { } a ? new Change.ModifyAttributesAccessControlAction { AttributesAccess = a } : null,
            ModifyMemberAccess = members is { } m ? new Change.ModifyMembersAccessControlAction { MembersAccess = m } : null,
            ModifyAddFromInviteLinkAccess = joinByLink is { } j ? new Change.ModifyAddFromInviteLinkAccessControlAction { AddFromInviteLinkAccess = j } : null,
            ModifyMemberLabelAccess = label is { } l ? new Change.ModifyMemberLabelAccessControlAction { MemberLabelAccess = l } : null
        };

        /// <summary>Creates a link password update and optionally changes the link's membership policy.</summary>
        public static Actions ModifyInviteLink(ByteString password, Access? joinByLink = null)
        {
            var change = ModifyAccess(joinByLink: joinByLink);
            change.ModifyInviteLinkPassword = new Change.ModifyInviteLinkPasswordAction { InviteLinkPassword = password };
            return change;
        }

        /// <summary>Creates an update to announcement-only message sending.</summary>
        public static Actions ModifyAnnouncementsOnly(bool enabled) =>
            new() { ModifyAnnouncementsOnly = new Change.ModifyAnnouncementsOnlyAction { AnnouncementsOnly = enabled } };

        /// <summary>Creates a request to terminate the group.</summary>
        public static Actions Terminate(bool clearMembership) =>
            new() { TerminateGroup = new Change.TerminateGroupAction { ClearMembership = clearMembership } };

        /// <summary>Adds candidates or sends invitations and removes any bans on those candidates.</summary>
        public Actions AddMembers(IEnumerable<GroupCandidate> candidates, IReadOnlySet<ServiceId> banned, Aci self)
        {
            var actions = new Actions();
            foreach (var candidate in candidates)
            {
                if (banned.Contains(candidate.ServiceId))
                    actions.DeleteMembersBanned.Add(new Change.DeleteMemberBannedAction { DeletedUserId = EncryptServiceId(candidate.ServiceId) });
                if (candidate.Credential is { } credential)
                    actions.AddMembers.Add(new Change.AddMemberAction { Added = CreateMember(candidate.ServiceId, credential, Role.Default) });
                else
                {
                    var invite = CreateInvitee(candidate.ServiceId, Role.Default);
                    invite.AddedByUserId = EncryptServiceId(self.ToServiceId());
                    actions.AddMembersPendingProfileKey.Add(new Change.AddMemberPendingProfileKeyAction { Added = invite });
                }
            }
            return actions;
        }

        /// <summary>Replaces the credentials of a change's direct additions with the supplied fresh credentials.</summary>
        public Actions ReplaceAddMembers(Actions change, IReadOnlyList<GroupCandidate> candidates)
        {
            if (change.AddMembers.Count != candidates.Count)
                throw new ArgumentException("Expected one candidate for each addition.", nameof(candidates));
            var value = change.Clone();
            for (int i = 0; i < candidates.Count; i++)
            {
                var candidate = candidates[i];
                value.AddMembers[i].Added = CreateMember(candidate.ServiceId, candidate.Credential ??
                    throw new ArgumentException("The replacement candidate lacks a credential.", nameof(candidates)),
                    change.AddMembers[i].Added.Role);
            }
            return value;
        }

        /// <summary>Creates a request for membership to be approved by a group administrator.</summary>
        public Actions RequestJoin(ExpiringProfileKeyCredential credential)
        {
            var result = new Actions();
            result.AddMembersPendingAdminApproval.Add(new Change.AddMemberPendingAdminApprovalAction
            {
                Added = new MemberPendingAdminApproval { Presentation = Present(credential) }
            });
            return result;
        }

        /// <summary>Creates a direct join using the applicant's profile credential.</summary>
        public Actions JoinDirect(ExpiringProfileKeyCredential credential)
        {
            var result = new Actions();
            result.AddMembers.Add(new Change.AddMemberAction { Added = CreateMember(credential.Aci.ToServiceId(), credential, Role.Default) });
            return result;
        }

        /// <summary>Creates a change to approve the specified accounts' pending join requests.</summary>
        public Actions ApproveJoinRequests(IEnumerable<Aci> members)
        {
            var result = new Actions();
            result.PromoteMembersPendingAdminApproval.Add(members.Select(member => new Change.PromoteMemberPendingAdminApprovalAction
            {
                UserId = EncryptServiceId(member.ToServiceId()), Role = Role.Default
            }));
            return result;
        }

        /// <summary>Creates a change to refuse the specified pending requests, optionally banning the accounts.</summary>
        public Actions RefuseJoinRequests(IReadOnlyCollection<Aci> members, IReadOnlyCollection<DecryptedBannedMember>? currentBans = null)
        {
            var result = currentBans is null ? new Actions() : Ban(members, currentBans);
            result.DeleteMembersPendingAdminApproval.Add(members.Select(member =>
                new Change.DeleteMemberPendingAdminApprovalAction { DeletedUserId = EncryptServiceId(member.ToServiceId()) }));
            return result;
        }

        /// <summary>Creates a change to remove the specified members, optionally banning them.</summary>
        public Actions RemoveMembers(IReadOnlyCollection<Aci> members, IReadOnlyCollection<DecryptedBannedMember>? currentBans = null)
        {
            var result = currentBans is null ? new Actions() : Ban(members, currentBans);
            result.DeleteMembers.Add(members.Select(member => new Change.DeleteMemberAction { DeletedUserId = EncryptServiceId(member.ToServiceId()) }));
            return result;
        }

        /// <summary>Creates a group leave change that can promote replacement administrators.</summary>
        public Actions Leave(Aci self, IEnumerable<Aci> administrators)
        {
            var result = RemoveMembers([self]);
            result.ModifyMemberRoles.Add(administrators.Select(member => new Change.ModifyMemberRoleAction
            {
                UserId = EncryptServiceId(member.ToServiceId()), Role = Role.Administrator
            }));
            return result;
        }

        /// <summary>Creates a change to ban accounts and evicts the oldest bans when the limit is reached.</summary>
        public Actions Ban(IReadOnlyCollection<Aci> members, IReadOnlyCollection<DecryptedBannedMember> currentBans,
            bool rejectJoinRequests = false)
        {
            var result = rejectJoinRequests ? RefuseJoinRequests(members) : new Actions();
            int space = Math.Max(0, currentBans.Count + members.Count - maxGroupSize);
            result.DeleteMembersBanned.Add(currentBans.OrderBy(ban => ban.Timestamp).Take(space).Select(ban =>
                new Change.DeleteMemberBannedAction
                {
                    DeletedUserId = EncryptServiceId(ServiceId.ParseBinary(ban.ServiceIdBytes.Span) ??
                        throw new InvalidDataException("A banned member is missing a valid identifier."))
                }));
            result.AddMembersBanned.Add(members.Select(member => new Change.AddMemberBannedAction
            {
                Added = new MemberBanned { UserId = EncryptServiceId(member.ToServiceId()) }
            }));
            return result;
        }

        /// <summary>Creates a change to lift bans on the specified identifiers.</summary>
        public Actions Unban(IEnumerable<ServiceId> members)
        {
            var result = new Actions();
            result.DeleteMembersBanned.Add(members.Select(member => new Change.DeleteMemberBannedAction { DeletedUserId = EncryptServiceId(member) }));
            return result;
        }

        /// <summary>Creates a change to delete invites identified by their original ciphertexts.</summary>
        public static Actions RemoveInvitations(IEnumerable<ByteString> inviteCiphertexts)
        {
            var result = new Actions();
            result.DeleteMembersPendingProfileKey.Add(inviteCiphertexts.Select(id => new Change.DeleteMemberPendingProfileKeyAction { DeletedUserId = id }));
            return result;
        }

        /// <summary>Creates a change to accept an invitation issued to the local ACI or PNI.</summary>
        public Actions AcceptInvite(ExpiringProfileKeyCredential credential, bool invitedByPni = false)
        {
            var result = new Actions();
            var presentation = Present(credential);
            if (invitedByPni)
                result.PromoteMembersPendingPniAciProfileKey.Add(new Change.PromoteMemberPendingPniAciProfileKeyAction { Presentation = presentation });
            else
                result.PromoteMembersPendingProfileKey.Add(new Change.PromoteMemberPendingProfileKeyAction { Presentation = presentation });
            return result;
        }

        /// <summary>Creates an update to the member's current profile credential.</summary>
        public Actions UpdateProfileKey(ExpiringProfileKeyCredential credential)
        {
            var result = new Actions();
            result.ModifyMemberProfileKeys.Add(new Change.ModifyMemberProfileKeyAction { Presentation = Present(credential) });
            return result;
        }

        /// <summary>Creates an update to a member's group role.</summary>
        public Actions ModifyMemberRole(Aci member, Role role)
        {
            var result = new Actions();
            result.ModifyMemberRoles.Add(new Change.ModifyMemberRoleAction { UserId = EncryptServiceId(member.ToServiceId()), Role = role });
            return result;
        }

        /// <summary>Creates an encrypted member label update. Empty text and emoji clear the label.</summary>
        public Actions ModifyMemberLabel(Aci member, string? text, string? emoji)
        {
            var result = new Actions();
            result.ModifyMemberLabels.Add(new Change.ModifyMemberLabelAction
            {
                UserId = EncryptServiceId(member.ToServiceId()), LabelString = EncryptLabel(text), LabelEmoji = EncryptLabel(emoji)
            });
            return result;
        }

        /// <summary>Verifies the raw signed actions and their group binding before decryption.</summary>
        public DecryptedGroupChange? DecryptChange(GroupChange change, bool verify = true)
        {
            if (change.ChangeEpoch > HighestKnownEpoch)
                return null;
            if (verify && !zk.ServerPublicParams.VerifySignature(change.Actions.Span, change.ServerSignature.Span))
                throw new CryptographicException("Invalid group change signature.");
            var actions = Actions.Parser.ParseFrom(change.Actions);
            if (verify && !actions.GroupId.Span.SequenceEqual(group.GetGroupIdentifier()))
                throw new CryptographicException("The signed change belongs to a different group.");
            return DecryptChange(actions);
        }

        /// <summary>Decrypts known actions from an authenticated transport or an already verified change.</summary>
        public DecryptedGroupChange DecryptChange(Actions actions, ServiceId? source = null)
        {
            var editor = source ?? DecryptServiceId(actions.SourceUserId);
            var value = new DecryptedGroupChange
            {
                EditorServiceIdBytes = ByteString.CopyFrom(editor.ToBinary()),
                Revision = actions.Version,
                NewAttributeAccess = actions.ModifyAttributesAccess?.AttributesAccess ?? Access.Unknown,
                NewMemberAccess = actions.ModifyMemberAccess?.MembersAccess ?? Access.Unknown,
                NewInviteLinkAccess = actions.ModifyAddFromInviteLinkAccess?.AddFromInviteLinkAccess ?? Access.Unknown,
                NewMemberLabelAccess = actions.ModifyMemberLabelAccess?.MemberLabelAccess ?? Access.Unknown,
                NewInviteLinkPassword = actions.ModifyInviteLinkPassword?.InviteLinkPassword ?? ByteString.Empty,
                NewIsAnnouncementGroup = actions.ModifyAnnouncementsOnly is { } announcement ? Enabled(announcement.AnnouncementsOnly) : EnabledState.Unknown,
                TerminateGroup = actions.TerminateGroup is not null
            };
            if (actions.ModifyTitle is { } title)
                value.NewTitle = new DecryptedString { Value = DecryptAttribute(title.Title).Title.Trim() };
            if (actions.ModifyDescription is { } description)
                value.NewDescription = new DecryptedString { Value = DecryptAttribute(description.Description).DescriptionText.Trim() };
            if (actions.ModifyAvatar is { } avatar)
                value.NewAvatar = new DecryptedString { Value = avatar.Avatar };
            if (actions.ModifyDisappearingMessageTimer is { } timer)
                value.NewTimer = new DecryptedTimer { Duration = DecryptAttribute(timer.Timer).DisappearingMessagesDuration };

            foreach (var addition in actions.AddMembers)
            {
                var added = DecryptMember(addition.Added ?? throw new InvalidDataException("A group change is missing the added member."));
                added.JoinedAtRevision = actions.Version;
                value.NewMembers.Add(added);
            }
            value.DeleteMembers.Add(actions.DeleteMembers.Select(action => DecryptAciBytes(action.DeletedUserId)));
            value.ModifyMemberRoles.Add(actions.ModifyMemberRoles.Select(action => new DecryptedModifyMemberRole
            {
                AciBytes = DecryptAciBytes(action.UserId), Role = action.Role
            }));
            value.ModifyMemberLabels.Add(actions.ModifyMemberLabels.Select(action => new DecryptedModifyMemberLabel
            {
                AciBytes = DecryptAciBytes(action.UserId), LabelString = DecryptLabel(action.LabelString), LabelEmoji = DecryptLabel(action.LabelEmoji)
            }));
            value.ModifiedProfileKeys.Add(actions.ModifyMemberProfileKeys.Select(action =>
                DecryptProfileUpdate(action.UserId, action.ProfileKey, action.Presentation, Role.Unknown)));
            value.NewPendingMembers.Add(actions.AddMembersPendingProfileKey.Select(action =>
                DecryptPending(action.Added ?? throw new InvalidDataException("A group change is missing the added invite."), normalizeRole: false)));
            value.DeletePendingMembers.Add(actions.DeleteMembersPendingProfileKey.Select(action => new DecryptedPendingMemberRemoval
            {
                ServiceIdBytes = TryDecryptServiceId(action.DeletedUserId), ServiceIdCipherText = action.DeletedUserId
            }));
            value.PromotePendingMembers.Add(actions.PromoteMembersPendingProfileKey.Select(action =>
                DecryptProfileUpdate(action.UserId, action.ProfileKey, action.Presentation, Role.Default)));
            value.NewRequestingMembers.Add(actions.AddMembersPendingAdminApproval.Select(action =>
                DecryptRequesting(action.Added ?? throw new InvalidDataException("A group change is missing the new request."))));
            value.DeleteRequestingMembers.Add(actions.DeleteMembersPendingAdminApproval.Select(action => DecryptServiceIdBytes(action.DeletedUserId)));
            value.PromoteRequestingMembers.Add(actions.PromoteMembersPendingAdminApproval.Select(action => new DecryptedApproveMember
            {
                AciBytes = DecryptAciBytes(action.UserId), Role = action.Role
            }));
            value.NewBannedMembers.Add(actions.AddMembersBanned.Select(action =>
                DecryptBan(action.Added ?? throw new InvalidDataException("A group change is missing the new ban."))));
            value.DeleteBannedMembers.Add(actions.DeleteMembersBanned.Select(action => new DecryptedBannedMember
            {
                ServiceIdBytes = DecryptServiceIdBytes(action.DeletedUserId)
            }));
            foreach (var promotion in actions.PromoteMembersPendingPniAciProfileKey)
            {
                var pni = DecryptServiceId(promotion.Pni).AsPni() ?? throw new InvalidDataException("A promoted PNI invite has an invalid PNI.");
                var member = DecryptProfileUpdate(promotion.UserId, promotion.ProfileKey, ByteString.Empty, Role.Default);
                member.PniBytes = ByteString.CopyFrom(pni.ToBinary());
                member.JoinedAtRevision = actions.Version;
                value.EditorServiceIdBytes = member.AciBytes;
                value.PromotePendingPniAciMembers.Add(member);
            }
            if (editor.Kind == ServiceIdKind.Pni)
            {
                if (actions.AddMembers.Count == 1)
                    value.EditorServiceIdBytes = actions.AddMembers[0].JoinFromInviteLink ? value.NewMembers[0].AciBytes : ByteString.Empty;
                else if (value.DeletePendingMembers.Count == 0 && value.PromotePendingPniAciMembers.Count == 0)
                    value.EditorServiceIdBytes = ByteString.Empty;
            }
            return value;
        }

        /// <summary>Extracts the accounts added by the supplied actions.</summary>
        public IReadOnlyList<ServiceId> DecryptAddedMembers(IEnumerable<Change.AddMemberAction> actions) =>
            actions.Select(action => action.Added.Presentation.IsEmpty
                ? RequireAci(DecryptServiceId(action.Added.UserId)).ToServiceId()
                : group.DecryptServiceId(ProfileKeyCredentialPresentation.Deserialize(action.Added.Presentation.Span).UidCiphertext)).ToArray();

        private DecryptedMember DecryptProfileUpdate(ByteString id, ByteString key, ByteString presentation, Role role)
        {
            var (aci, profile) = DecryptProfile(id, key, id.IsEmpty || key.IsEmpty ? presentation : ByteString.Empty);
            return new()
            {
                AciBytes = ByteString.CopyFrom(aci.ToBinary()), JoinedAtRevision = uint.MaxValue, ProfileKey = profile, Role = role
            };
        }
    }
}
