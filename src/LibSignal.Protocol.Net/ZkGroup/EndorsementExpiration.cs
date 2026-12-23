// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/endorsement_expiration.rs (libsignal v0.110.0).

#nullable enable

namespace LibSignal.ZkGroup;

internal static class EndorsementExpiration
{
    internal static ulong Default(ulong currentTime)
    {
        ulong day = CredentialTime.SecondsPerDay;
        ulong expiration = checked(currentTime - currentTime % day + 2 * day);
        return expiration - currentTime < day + 3600 ? checked(expiration + day) : expiration;
    }

    internal static bool IsValid(ulong expiration, ulong now) =>
        CredentialTime.IsDayAligned(expiration) && expiration >= now && expiration - now is >= 7200 and <= 7 * CredentialTime.SecondsPerDay;
}
