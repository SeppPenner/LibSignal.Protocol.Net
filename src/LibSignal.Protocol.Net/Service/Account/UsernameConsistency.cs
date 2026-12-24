// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/profiles/manage/UsernameRepository.kt (Signal-Android v8.40.2).

#nullable enable

using System;

namespace LibSignal.Service.Account;

/// <summary>Reports which saved username properties a consistency check needs to repair.</summary>
public enum UsernameConsistencyStatus
{
    /// <summary>The saved username and link agree with the service.</summary>
    InSync,
    /// <summary>The link needs to be replaced.</summary>
    LinkMismatch,
    /// <summary>The username and its link need to be reclaimed or replaced.</summary>
    UsernameAndLinkMismatch
}

/// <summary>Tracks the consecutive mismatches observed when checking saved username state.</summary>
/// <param name="Status">The last confirmed consistency state.</param>
/// <param name="ConsecutiveMismatches">The number of unconfirmed mismatches since the last state change.</param>
public sealed record UsernameConsistency(UsernameConsistencyStatus Status = UsernameConsistencyStatus.InSync, int ConsecutiveMismatches = 0)
{
    /// <summary>Records a consistency check, confirming a mismatch on the third consecutive failure.</summary>
    public UsernameConsistency Observe(UsernameConsistencyStatus observation)
    {
        if (!Enum.IsDefined(observation))
            throw new ArgumentOutOfRangeException(nameof(observation));
        if (observation == UsernameConsistencyStatus.InSync)
            return new();
        return ConsecutiveMismatches >= 2 ? new(observation) : this with { ConsecutiveMismatches = ConsecutiveMismatches + 1 };
    }
}
