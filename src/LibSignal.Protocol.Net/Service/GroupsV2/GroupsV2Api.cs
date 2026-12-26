// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/groupsv2/GroupsV2Api.java,
// GroupsV2ApiHelper.kt, CredentialResponse.kt, TemporalCredential.kt, GroupsV2AuthorizationString.java
// and internal/push/PushServiceSocket.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Service.Proto.Groups;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;
using LibSignal.ZkGroup;

namespace LibSignal.Service.GroupsV2;

/// <summary>Group-specific Basic authorization derived from public parameters and a credential presentation.</summary>
public sealed class GroupsV2AuthorizationString
{
    /// <summary>Encodes the group public parameters and authentication credential presentation.</summary>
    public GroupsV2AuthorizationString(GroupSecretParams group, AuthCredentialPresentation presentation)
    {
        Value = SignalCredentials.BasicAuthorization(
            Convert.ToHexStringLower(group.GetPublicParams().Serialize()),
            Convert.ToHexStringLower(presentation.Serialize()));
    }

    /// <summary>The value to send in the Authorization header.</summary>
    public string Value { get; }

    /// <summary>Creates authorization for a group using an already verified temporal credential.</summary>
    public static GroupsV2AuthorizationString Create(GroupSecretParams group, ServerPublicParams server,
        AuthCredentialWithPni credential) => new(group, credential.Present(server, group, RandomNumberGenerator.GetBytes(32)));
}

/// <summary>A group or call-link credential returned by the chat service.</summary>
/// <param name="Credential">The serialized credential response.</param>
/// <param name="RedemptionTime">The credential's redemption day in Unix epoch seconds.</param>
public sealed record TemporalCredential(byte[] Credential, ulong RedemptionTime);

/// <summary>Credentials issued for the requested period.</summary>
/// <param name="Credentials">The group authentication credentials.</param>
/// <param name="CallLinkAuthCredentials">The call-link authentication credentials.</param>
public sealed record CredentialResponse(IReadOnlyList<TemporalCredential>? Credentials = null,
    IReadOnlyList<TemporalCredential>? CallLinkAuthCredentials = null)
{
    /// <summary>The group authentication credentials, empty when the response omits them.</summary>
    public IReadOnlyList<TemporalCredential> Credentials { get; init; } = Credentials ?? [];

    /// <summary>The call-link authentication credentials, empty when the response omits them.</summary>
    public IReadOnlyList<TemporalCredential> CallLinkAuthCredentials { get; init; } = CallLinkAuthCredentials ?? [];

    /// <summary>Decodes both credential lists into read-only maps keyed by Unix redemption seconds.</summary>
    public GroupCredentialMaps Decode()
    {
        var groups = new Dictionary<ulong, AuthCredentialWithPniResponse>();
        var calls = new Dictionary<ulong, CallLinkAuthCredentialResponse>();
        try
        {
            foreach (var item in Credentials)
                groups[item.RedemptionTime] = AuthCredentialWithPniResponse.Deserialize(item.Credential);
            foreach (var item in CallLinkAuthCredentials)
                calls[item.RedemptionTime] = CallLinkAuthCredentialResponse.Deserialize(item.Credential);
        }
        catch (Exception error) when (error is FormatException or CryptographicException or InvalidDataException)
        {
            throw new MalformedServiceResponseException("The response contained an invalid group or call-link credential.", error);
        }
        return new(new ReadOnlyDictionary<ulong, AuthCredentialWithPniResponse>(groups),
            new ReadOnlyDictionary<ulong, CallLinkAuthCredentialResponse>(calls));
    }
}

/// <summary>Decoded credential responses indexed by redemption day.</summary>
/// <param name="Groups">The group authentication credentials before verification and presentation.</param>
/// <param name="CallLinks">The call-link authentication credentials before verification and presentation.</param>
public sealed record GroupCredentialMaps(IReadOnlyDictionary<ulong, AuthCredentialWithPniResponse> Groups,
    IReadOnlyDictionary<ulong, CallLinkAuthCredentialResponse> CallLinks);

/// <summary>A page of encrypted group changes and its optional pagination range.</summary>
/// <param name="Changes">The encrypted group states and changes.</param>
/// <param name="Range">The revision range supplied with a partial response.</param>
public sealed record GroupHistoryPage(GroupChanges Changes, ContentRange? Range)
{
    /// <summary>The first revision to request for the next page, when there is one.</summary>
    public int? NextRevision => Range is null ? null : checked(Range.RangeEnd + 1);
}

/// <summary>Fetches group credentials and accesses the Groups v2 storage endpoints.</summary>
public sealed class GroupsV2Api(SignalWebSocket authenticated, PushServiceSocket socket)
{
    private const string GroupPath = "/v2/groups/";

    /// <summary>Fetches group and call-link credentials for a seven-day interval.</summary>
    public Task<CredentialResponse> GetCredentialsAsync(ulong todaySeconds, CancellationToken cancellationToken = default)
    {
        ulong end = checked(todaySeconds + 7 * 86400);
        return authenticated.RequestJsonAsync<CredentialResponse>(HttpMethod.Get,
            FormattableString.Invariant($"/v1/certificate/auth/group?redemptionStartSeconds={todaySeconds}&redemptionEndSeconds={end}&v101=true"),
            cancellationToken: cancellationToken);
    }

    /// <summary>Creates a group using its encrypted protobuf state.</summary>
    public Task<GroupResponse> CreateGroupAsync(Group group, GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default) =>
        RequestAsync(HttpMethod.Put, GroupPath, authorization, GroupResponse.Parser, true, group, cancellationToken);

    /// <summary>Reads the current encrypted group state.</summary>
    public Task<GroupResponse> GetGroupAsync(GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default) =>
        RequestAsync(HttpMethod.Get, GroupPath, authorization, GroupResponse.Parser, true, null, cancellationToken);

    /// <summary>Retrieves a form for uploading an encrypted group avatar.</summary>
    public Task<AvatarUploadAttributes> GetAvatarUploadFormAsync(GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default) =>
        RequestAsync(HttpMethod.Get, GroupPath + "avatar/form", authorization, AvatarUploadAttributes.Parser,
            false, null, cancellationToken);

    /// <summary>Applies an encrypted group change, optionally using an invite-link password.</summary>
    public Task<GroupChangeResponse> PatchGroupAsync(GroupChange.Types.Actions change, GroupsV2AuthorizationString authorization,
        ReadOnlyMemory<byte>? invitePassword = null, CancellationToken cancellationToken = default) =>
        RequestAsync(HttpMethod.Patch, invitePassword is { } password
                ? GroupPath + "?inviteLinkPassword=" + PushServiceSocket.Base64Url(password.Span) : GroupPath,
            authorization, GroupChangeResponse.Parser, true, change, cancellationToken);

    /// <summary>Retrieves a page of group changes and any send endorsements the service returns.</summary>
    public async Task<GroupHistoryPage> GetHistoryAsync(int fromRevision, int maximumEpoch, bool includeFirstState,
        long cachedEndorsementsExpirationSeconds, GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default)
    {
        string path = FormattableString.Invariant(
            $"/v2/groups/logs/{fromRevision}?maxSupportedChangeEpoch={maximumEpoch}&includeFirstState={PushServiceSocket.QueryBoolean(includeFirstState)}&includeLastState=false");
        var headers = new Dictionary<string, string>
        {
            ["Cached-Send-Endorsements"] = cachedEndorsementsExpirationSeconds.ToString(CultureInfo.InvariantCulture)
        };
        ChatResponse response = await socket.RequestStorageAsync(HttpMethod.Get, path, authorization.Value, null, headers,
            cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is not (200 or 206))
            throw GroupStatusException.Map(response, HttpMethod.Get, hasGroupStatusRules: true);
        var changes = ServiceResponseMapper.ReadProto(response.Body, GroupChanges.Parser);
        ContentRange? range = response.StatusCode == 206
            ? ContentRange.Parse(ReadHeader(response, "Content-Range")) ??
                throw new MalformedServiceResponseException("The group history response is missing a valid Content-Range.")
            : null;
        return new(changes, range);
    }

    /// <summary>Retrieves the revision at which the member joined.</summary>
    public async Task<uint> GetJoinedAtRevisionAsync(GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default) =>
        (await RequestAsync(HttpMethod.Get, GroupPath + "joined_at_version", authorization, Member.Parser,
            true, null, cancellationToken).ConfigureAwait(false)).JoinedAtVersion;

    /// <summary>Retrieves information for joining a group with an optional invite-link password.</summary>
    public Task<GroupJoinInfo> GetJoinInfoAsync(GroupsV2AuthorizationString authorization,
        ReadOnlyMemory<byte> invitePassword = default, CancellationToken cancellationToken = default) =>
        RequestAsync(HttpMethod.Get, GroupPath + "join/" + PushServiceSocket.Base64Url(invitePassword.Span),
            authorization, GroupJoinInfo.Parser, true, null, cancellationToken);

    /// <summary>Fetches a credential for use with services outside the groups service.</summary>
    public Task<ExternalGroupCredential> GetExternalCredentialAsync(GroupsV2AuthorizationString authorization,
        CancellationToken cancellationToken = default) =>
        RequestAsync(HttpMethod.Get, GroupPath + "token", authorization, ExternalGroupCredential.Parser,
            false, null, cancellationToken);

    private async Task<T> RequestAsync<T>(HttpMethod method, string path, GroupsV2AuthorizationString authorization,
        MessageParser<T> parser, bool requireTimestamp, IMessage? body, CancellationToken token) where T : IMessage<T>
    {
        ChatResponse response = await socket.RequestStorageAsync(method, path, authorization.Value, body, null, token)
            .ConfigureAwait(false);
        if (response.StatusCode != 200)
            throw GroupStatusException.Map(response, method, requireTimestamp, path.StartsWith(GroupPath + "join/", StringComparison.Ordinal));
        return ServiceResponseMapper.ReadProto(response.Body, parser);
    }

    private static string? ReadHeader(ChatResponse response, string name) =>
        response.Headers.FirstOrDefault(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?
            [(name.Length + 1)..].Trim();

}
