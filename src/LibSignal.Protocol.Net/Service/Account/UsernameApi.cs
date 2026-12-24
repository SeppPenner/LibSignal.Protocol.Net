// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/UsernameApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Usernames;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Account;

/// <summary>Looks up username hashes and links on an anonymous chat connection.</summary>
public sealed class UsernameApi(SignalWebSocket unauthenticated)
{
    /// <summary>Resolves the username to its ACI, or returns null when no account has the username.</summary>
    public async Task<Aci?> GetAciByUsernameAsync(Username username, CancellationToken cancellationToken = default)
    {
        ChatConnection connection = await unauthenticated.GetChatConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await connection.LookupUsernameHashAsync(username.Hash(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Resolves and decrypts a username link, or returns null when no such link exists.</summary>
    public async Task<Username?> GetDecryptedUsernameFromLinkAsync(Guid serverId, ReadOnlyMemory<byte> entropy,
        CancellationToken cancellationToken = default)
    {
        ChatConnection connection = await unauthenticated.GetChatConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await connection.LookupUsernameLinkAsync(serverId, entropy, cancellationToken).ConfigureAwait(false);
    }
}
