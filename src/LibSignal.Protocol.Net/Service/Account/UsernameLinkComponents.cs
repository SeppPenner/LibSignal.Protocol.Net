// SPDX-License-Identifier: AGPL-3.0-only
// Port of app/src/main/java/org/thoughtcrime/securesms/profiles/manage/UsernameRepository.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Text.RegularExpressions;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Usernames;

namespace LibSignal.Service.Account;

/// <summary>The decryption entropy and server handle carried by a shareable username link.</summary>
public sealed record UsernameLinkComponents
{
    private const string Prefix = "https://signal.me/#eu/";
    private static readonly Regex LinkPattern = new(@"(?:https://)?signal\.me/?#eu/([a-zA-Z0-9+\-_/]+)",
        RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    /// <summary>Creates link material from a server handle and its 32-byte entropy.</summary>
    public UsernameLinkComponents(Guid handle, ByteString entropy)
    {
        ArgumentNullException.ThrowIfNull(entropy);
        if (entropy.Length != 32)
            throw new ArgumentException("Username link entropy must be 32 bytes.", nameof(entropy));
        Handle = handle;
        Entropy = entropy;
    }

    /// <summary>The encrypted link's server handle.</summary>
    public Guid Handle { get; }

    /// <summary>The entropy used to decrypt the username.</summary>
    public ByteString Entropy { get; }

    /// <summary>Encodes the entropy and network-order handle as a shareable Signal URL.</summary>
    public string ToUrl()
    {
        Span<byte> bytes = stackalloc byte[48];
        Entropy.Span.CopyTo(bytes);
        Handle.TryWriteBytes(bytes[32..], bigEndian: true, out _);
        return Prefix + PushServiceSocket.Base64Url(bytes);
    }

    /// <summary>Parses Signal username link material, returning null for an invalid link.</summary>
    public static UsernameLinkComponents? Parse(string url)
    {
        ArgumentNullException.ThrowIfNull(url);
        var payload = LinkPattern.Match(url).Groups[1].ValueSpan;
        if (payload.Length != 64)
            return null;

        Span<char> encoded = stackalloc char[64];
        payload.CopyTo(encoded);
        encoded.Replace('-', '+');
        encoded.Replace('_', '/');
        Span<byte> bytes = stackalloc byte[48];
        if (!Convert.TryFromBase64Chars(encoded, bytes, out int decoded) || decoded != bytes.Length)
            return null;
        return new(new Guid(bytes[32..], bigEndian: true), ByteString.CopyFrom(bytes[..32]));
    }

    /// <inheritdoc/>
    public override string ToString() => nameof(UsernameLinkComponents);
}

/// <summary>The decrypted username and the account currently holding it, if one exists.</summary>
/// <param name="Username">The name authenticated with the link entropy.</param>
/// <param name="Account">The resolved account, when the name is still reserved.</param>
public sealed record UsernameLinkResolution(Username Username, Aci? Account);
