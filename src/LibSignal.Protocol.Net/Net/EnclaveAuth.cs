// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/auth.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace LibSignal.Net;

/// <summary>Credentials issued by the chat service for an enclave connection.</summary>
public sealed class EnclaveAuth
{
    /// <summary>Creates credentials from a service username and password.</summary>
    public EnclaveAuth(string username, string password)
    {
        Username = username ?? throw new ArgumentNullException(nameof(username));
        Password = password ?? throw new ArgumentNullException(nameof(password));
    }

    /// <summary>Gets the service username.</summary>
    public string Username { get; }
    /// <summary>Gets the service password.</summary>
    public string Password { get; }

    /// <summary>Creates timestamped credentials from a service UID and its shared secret.</summary>
    public static EnclaveAuth FromUidAndSecret(ReadOnlySpan<byte> uid, ReadOnlySpan<byte> secret, DateTimeOffset now)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(uid.Length, 16, nameof(uid));
        ArgumentOutOfRangeException.ThrowIfNotEqual(secret.Length, 32, nameof(secret));
        string username = Convert.ToHexStringLower(uid);
        return new EnclaveAuth(username, CreateOtp(username, secret, now));
    }

    /// <summary>Computes the timestamp-prefixed password for an enclave's HTTP authorization.</summary>
    public static string CreateOtp(string username, ReadOnlySpan<byte> secret, DateTimeOffset now)
    {
        long seconds = now.ToUnixTimeSeconds();
        ArgumentOutOfRangeException.ThrowIfNegative(seconds, nameof(now));
        string timestamp = seconds.ToString(CultureInfo.InvariantCulture);
        Span<byte> digest = stackalloc byte[32];
        HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes($"{username}:{timestamp}"), digest);
        return $"{timestamp}:{Convert.ToHexStringLower(digest[..10])}";
    }

    /// <summary>Returns the value of the HTTP Authorization header.</summary>
    public string GetAuthorizationHeader() => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Username}:{Password}"));
}
