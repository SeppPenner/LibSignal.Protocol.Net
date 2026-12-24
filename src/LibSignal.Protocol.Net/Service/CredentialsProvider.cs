// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/util/CredentialsProvider.java
// and internal/util/StaticCredentialsProvider.java (Signal-Android v8.40.2).

#nullable enable

using System;
using LibSignal.Core;
using LibSignal.Net;

namespace LibSignal.Service;

/// <summary>Account and device identifiers used to authenticate Android-compatible service requests.</summary>
/// <param name="Aci">The account identifier, if registered.</param>
/// <param name="Pni">The phone-number identifier, if available.</param>
/// <param name="Number">The phone number, if available.</param>
/// <param name="DeviceId">The device number.</param>
/// <param name="Password">The optional device password.</param>
public sealed record CredentialsProvider(Aci? Aci, Pni? Pni, E164? Number, DeviceId DeviceId, string? Password)
{
    /// <summary>Whether an account identifier or password is missing.</summary>
    public bool IsInvalid => Aci is null || Password is null;

    /// <summary>The authentication username. Primary devices omit the numeric suffix.</summary>
    public string? Username => Aci is { } aci
        ? DeviceId.Value == 1 ? aci.ToString() : FormattableString.Invariant($"{aci}.{DeviceId}")
        : null;

    /// <summary>Provides Basic credentials once the account has an identifier and password.</summary>
    public SignalCredentials? GetCredentials() => Username is { } username && Password is { } password
        ? new(username, password) : null;

    /// <summary>Uses the phone number for HTTPS Basic authentication until an ACI is assigned.</summary>
    public SignalCredentials? GetRestCredentials()
    {
        string? username = Username ?? (Number is null ? null : DeviceId.Value == 1
            ? Number.ToString() : FormattableString.Invariant($"{Number}.{DeviceId}"));
        return username is not null && Password is { } password ? new(username, password) : null;
    }

    /// <summary>Returns the account and device identifiers with the password excluded.</summary>
    public override string ToString() => $"CredentialsProvider {{ Username = {Username} }}";
}
