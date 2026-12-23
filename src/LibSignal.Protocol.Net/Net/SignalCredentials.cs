// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/auth.rs and rust/net/src/chat.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Text;
using LibSignal.Core;

namespace LibSignal.Net;

/// <summary>Username and password for Signal HTTP Basic authentication.</summary>
public sealed class SignalCredentials
{
    /// <summary>Creates credentials from the server-issued username and password.</summary>
    public SignalCredentials(string username, string password)
    {
        ArgumentNullException.ThrowIfNull(username);
        ArgumentNullException.ThrowIfNull(password);
        if (username.Contains(':', StringComparison.Ordinal))
            throw new ArgumentException("A Basic authentication username cannot contain a colon.", nameof(username));
        Username = username;
        Password = password;
    }

    /// <summary>The authentication username.</summary>
    public string Username { get; }

    /// <summary>The authentication password.</summary>
    public string Password { get; }

    /// <summary>Creates credentials for an authenticated Signal device.</summary>
    public static SignalCredentials ForDevice(Aci aci, DeviceId deviceId, string password) =>
        new(FormattableString.Invariant($"{aci}.{deviceId}"), password);

    internal string Authorization => BasicAuthorization(Username, Password);

    internal static string BasicAuthorization(string username, string password) =>
        "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username}:{password}"));
}
