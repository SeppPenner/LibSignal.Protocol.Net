// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Api.java,
// GroupAvatarUploader.kt, GroupHistoryPage.kt, DecryptedGroupChangeLog.kt and
// NoCredentialForRedemptionTimeException.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Service.Proto.Groups;
using LibSignal.Service.Proto.Groups.Local;
using LibSignal.ZkGroup;
using Actions = LibSignal.Service.Proto.Groups.GroupChange.Types.Actions;

namespace LibSignal.Service.GroupsV2;

/// <summary>Uploads encrypted group avatars using a form issued by the groups service.</summary>
public sealed class GroupAvatarUploader(GroupsV2Api api, CdnUploads cdn)
{
    /// <summary>Encrypts and uploads an avatar, returning its CDN key.</summary>
    public async Task<string> UploadAsync(ByteString avatar, GroupsV2Operations.GroupOperations group,
        GroupsV2AuthorizationString authorization, CancellationToken cancellationToken = default)
    {
        var form = await api.GetAvatarUploadFormAsync(authorization, cancellationToken).ConfigureAwait(false);
        return await cdn.UploadAvatarAsync(form, group.EncryptAvatar(avatar).Memory, cancellationToken: cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>A group history entry carrying a snapshot, a change, or both for the same revision.</summary>
public sealed class DecryptedGroupChangeLog
{
    /// <summary>Validates that the entry contains state or a change and their revisions agree.</summary>
    public DecryptedGroupChangeLog(DecryptedGroup? group, DecryptedGroupChange? change)
    {
        if (group is null && change is null || group is not null && change is not null && group.Revision != change.Revision)
            throw new InvalidDataException("A group history entry has missing or inconsistent revision data.");
        (Group, Change) = (group, change);
    }

    /// <summary>The full group snapshot, when the service sent one.</summary>
    public DecryptedGroup? Group { get; }

    /// <summary>The change producing the snapshot's revision, when the service sent one.</summary>
    public DecryptedGroupChange? Change { get; }

    /// <summary>The revision associated with the entry.</summary>
    public uint Revision => Group?.Revision ?? Change!.Revision;
}

/// <summary>Decrypted group history and the metadata needed to request the next page.</summary>
/// <param name="Changes">The decrypted log entries in service order.</param>
/// <param name="Endorsements">The optional endorsement response for the current membership.</param>
/// <param name="NextRevision">The first revision on the next page, when more are available.</param>
public sealed record DecryptedGroupHistoryPage(IReadOnlyList<DecryptedGroupChangeLog> Changes,
    GroupSendEndorsementsResponse? Endorsements, int? NextRevision);

/// <summary>A group patch with the signed bytes to forward and the locally decoded actions.</summary>
/// <param name="SignedChange">The signed change returned by the service.</param>
/// <param name="Change">The decrypted change if the returned epoch is supported.</param>
/// <param name="Endorsements">The new membership endorsements supplied by the service, when present.</param>
public sealed record DecryptedGroupPatch(GroupChange SignedChange, DecryptedGroupChange? Change,
    GroupSendEndorsementsResponse? Endorsements);

/// <summary>Combines the Groups v2 API with group encryption, credentials and history processing.</summary>
public sealed class GroupsV2Service(GroupsV2Api api, ClientZkOperations crypto, int maxGroupSize,
    GroupAvatarUploader? avatars = null)
{
    private const ulong SecondsPerDay = 86_400;
    private readonly GroupsV2Operations operations = new(crypto, maxGroupSize);

    /// <summary>Returns the UTC redemption day containing the supplied time, in Unix epoch seconds.</summary>
    public static ulong RedemptionTime(DateTimeOffset now)
    {
        ulong seconds = checked((ulong)now.ToUnixTimeSeconds());
        return seconds - seconds % SecondsPerDay;
    }

    /// <summary>Fetches a seven-day batch of group and call link credentials for the account.</summary>
    public Task<CredentialResponse> GetCredentialsAsync(DateTimeOffset now, CancellationToken cancellationToken = default) =>
        api.GetCredentialsAsync(RedemptionTime(now), cancellationToken);

    /// <summary>Fetches and decodes the group's and call link's credential responses by redemption day.</summary>
    public async Task<GroupCredentialMaps> GetCredentialMapsAsync(DateTimeOffset now, CancellationToken cancellationToken = default) =>
        (await GetCredentialsAsync(now, cancellationToken).ConfigureAwait(false)).Decode();

    /// <summary>Verifies the credential for the chosen day and creates per-group authorization.</summary>
    public GroupsV2AuthorizationString Authorize(GroupSecretParams group, Aci aci, Pni? pni,
        ReadOnlySpan<byte> accountSalt, DateTimeOffset now, CredentialResponse response)
    {
        ulong day = RedemptionTime(now);
        var record = response.Credentials?.LastOrDefault(value => value.RedemptionTime == day) ??
            throw new KeyNotFoundException("No group credential for the current redemption day.");
        var credential = AuthCredentialWithPniResponse.Deserialize(record.Credential);
        var accepted = pni is { } phone ? credential.Receive(crypto.ServerPublicParams, aci, phone, day) :
            credential.ReceiveWithoutPni(crypto.ServerPublicParams, aci, accountSalt, day);
        return new GroupsV2AuthorizationString(group, crypto.PresentAuth(accepted, group));
    }

    /// <summary>Creates a group, uploading its avatar when one was supplied.</summary>
    public async Task<DecryptedGroupResponse> CreateGroupAsync(NewGroup newGroup, GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default)
    {
        var group = operations.ForGroup(newGroup.SecretParams);
        var state = newGroup.State.Clone();
        if (newGroup.Avatar is { } avatar)
        {
            var uploader = avatars ?? throw new InvalidOperationException("A group avatar uploader is required.");
            state.AvatarUrl = await uploader.UploadAsync(avatar, group, authorization, cancellationToken).ConfigureAwait(false);
        }
        return group.DecryptGroup(await api.CreateGroupAsync(state, authorization, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Fetches and decrypts the latest group snapshot.</summary>
    public async Task<DecryptedGroupResponse> GetGroupAsync(GroupSecretParams group, GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default) =>
        operations.ForGroup(group).DecryptGroup(await api.GetGroupAsync(authorization, cancellationToken).ConfigureAwait(false));

    /// <summary>Submits a change and verifies the returned signed action sequence.</summary>
    public async Task<DecryptedGroupChange?> PatchAsync(GroupSecretParams group, Actions change,
        GroupsV2AuthorizationString authorization, ReadOnlyMemory<byte>? password = null,
        CancellationToken cancellationToken = default) =>
        (await PatchWithEndorsementsAsync(group, change, authorization, password, cancellationToken).ConfigureAwait(false)).Change;

    /// <summary>Submits a change and returns the verified action sequence, signed bytes and any renewed endorsements.</summary>
    public async Task<DecryptedGroupPatch> PatchWithEndorsementsAsync(GroupSecretParams group, Actions change,
        GroupsV2AuthorizationString authorization, ReadOnlyMemory<byte>? password = null,
        CancellationToken cancellationToken = default)
    {
        var response = await api.PatchGroupAsync(change, authorization, password, cancellationToken).ConfigureAwait(false);
        var signed = response.GroupChange ?? throw new InvalidDataException("The groups service omitted its signed change.");
        return new(signed, operations.ForGroup(group).DecryptChange(signed),
            GroupsV2Operations.GroupOperations.ParseEndorsements(response.GroupSendEndorsementsResponse));
    }

    /// <summary>Fetches and decrypts a page of group history.</summary>
    public async Task<DecryptedGroupHistoryPage> GetHistoryAsync(GroupSecretParams group, int fromRevision, bool includeFirstState,
        long cachedEndorsementsExpirationSeconds, GroupsV2AuthorizationString authorization, CancellationToken cancellationToken = default)
    {
        var raw = await api.GetHistoryAsync(fromRevision, GroupsV2Operations.HighestKnownEpoch, includeFirstState,
            cachedEndorsementsExpirationSeconds, authorization, cancellationToken).ConfigureAwait(false);
        var decoder = operations.ForGroup(group);
        var history = raw.Changes.GroupChanges_.Select(entry => new DecryptedGroupChangeLog(
            entry.GroupState is { } state ? decoder.DecryptGroup(state) : null,
            entry.GroupChange is { } change ? decoder.DecryptChange(change, verify: false) : null)).ToArray();
        return new(history, GroupsV2Operations.GroupOperations.ParseEndorsements(raw.Changes.GroupSendEndorsementsResponse), raw.NextRevision);
    }

    /// <summary>Fetches and decrypts the metadata for an invite link.</summary>
    public async Task<DecryptedGroupJoinInfo> GetJoinInfoAsync(GroupSecretParams group, GroupsV2AuthorizationString authorization,
        ReadOnlyMemory<byte> password = default, CancellationToken cancellationToken = default) =>
        operations.ForGroup(group).DecryptJoinInfo(await api.GetJoinInfoAsync(authorization, password, cancellationToken).ConfigureAwait(false));
}
