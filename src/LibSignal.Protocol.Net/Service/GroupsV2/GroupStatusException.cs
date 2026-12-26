// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushServiceSocket.java,
// GroupPatchResponse.kt and exceptions/GroupExistsException.java, GroupNotFoundException.java,
// GroupPatchNotAcceptedException.java, GroupTerminatedException.java, ForbiddenException.java
// and NotInGroupException.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using LibSignal.Net;
using LibSignal.Service.Storage;

namespace LibSignal.Service.GroupsV2;

/// <summary>Endpoint-specific reasons that a Groups v2 request failed.</summary>
public enum GroupFailure
{
    /// <summary>The group already exists.</summary>
    GroupExists,
    /// <summary>The group does not exist.</summary>
    GroupNotFound,
    /// <summary>The current account is outside the group.</summary>
    NotInGroup,
    /// <summary>The join request was forbidden.</summary>
    Forbidden,
    /// <summary>The service rejected the proposed group change.</summary>
    PatchRejected,
    /// <summary>The group has been terminated.</summary>
    Terminated,
    /// <summary>The response lacks the service's confirmation header.</summary>
    MissingServerTimestamp
}

/// <summary>A group server response with endpoint-specific error details.</summary>
public sealed class GroupStatusException : ServiceStatusException
{
    private GroupStatusException(ChatResponse response, GroupFailure failure, string? serverDetail = null) : base(response) =>
        (Failure, ServerDetail) = (failure, serverDetail);

    /// <summary>The reason for rejection on this group endpoint.</summary>
    public GroupFailure Failure { get; }

    /// <summary>The reason reported for a rejected join or patch, when provided.</summary>
    public string? ServerDetail { get; }

    /// <summary>Whether the group service refused this join because the account is banned.</summary>
    public bool IsBanned => Failure == GroupFailure.Forbidden &&
        string.Equals(ServerDetail, "banned", StringComparison.OrdinalIgnoreCase);

    internal static ServiceStatusException Map(ChatResponse response, HttpMethod method, bool hasGroupStatusRules,
        bool join = false)
    {
        var raw = new ServiceStatusException(response);
        if (!hasGroupStatusRules)
            return StorageStatusException.Map(response);
        if (!raw.Headers.ContainsKey("X-Signal-Timestamp"))
            return new GroupStatusException(response, GroupFailure.MissingServerTimestamp);

        GroupFailure? failure = response.StatusCode switch
        {
            409 when method == HttpMethod.Put => GroupFailure.GroupExists,
            403 when join => GroupFailure.Forbidden,
            403 when method == HttpMethod.Get => GroupFailure.NotInGroup,
            404 when method == HttpMethod.Get && !join => GroupFailure.GroupNotFound,
            400 when method == HttpMethod.Patch => GroupFailure.PatchRejected,
            423 when method == HttpMethod.Patch || join => GroupFailure.Terminated,
            _ => null
        };
        return failure switch
        {
            GroupFailure.Forbidden => new GroupStatusException(response, failure.Value,
                raw.Headers.GetValueOrDefault("X-Signal-Forbidden-Reason")),
            GroupFailure.PatchRejected => new GroupStatusException(response, failure.Value,
                ServiceResponseMapper.TryReadJson<GroupPatchResponse>(response.Body)?.Message),
            { } reason => new GroupStatusException(response, reason),
            _ => StorageStatusException.Map(response)
        };
    }

    private sealed record GroupPatchResponse(string? Message);
}
