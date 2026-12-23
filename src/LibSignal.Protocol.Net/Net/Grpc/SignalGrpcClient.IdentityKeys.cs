// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/keys.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Protocol;
using KeysRpc = LibSignal.Net.Grpc.Keys;

namespace LibSignal.Net;

/// <summary>The result of checking an account's identity key fingerprint.</summary>
public enum IdentityKeyCheckOutcome
{
    /// <summary>The stored and supplied key fingerprints matched.</summary>
    Matched,
    /// <summary>The server returned the current key for the account.</summary>
    NewKey,
    /// <summary>The account or the requested identity was not found.</summary>
    AccountNotFound,
}

/// <summary>The fingerprint check result for a target account.</summary>
/// <param name="Account">The service identifier paired with the response.</param>
/// <param name="Outcome">The result reported by the server.</param>
/// <param name="Key">The current identity key when the fingerprint did not match.</param>
public sealed record IdentityKeyCheckResult(ServiceId Account, IdentityKeyCheckOutcome Outcome, IdentityKey? Key = null);

public sealed partial class SignalGrpcClient
{
    /// <summary>Checks identity keys anonymously and pairs the responses with the requested accounts in order.</summary>
    public async IAsyncEnumerable<IdentityKeyCheckResult> CheckIdentityKeysAsync(
        IReadOnlyList<(ServiceId Account, IdentityKey Key)> accounts, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(accounts);
        var input = accounts.ToArray();
        var requests = input.Select(item => new KeysRpc.CheckIdentityKeyRequest
        {
            TargetIdentifier = ChatConnection.ToGrpcServiceId(item.Account),
            Fingerprint = ByteString.CopyFrom(SHA256.HashData(item.Key.Serialize()).AsSpan(0, 4)),
        }).ToAsyncEnumerable();
        int index = 0;
        await foreach (KeysRpc.CheckIdentityKeyResponse response in CheckIdentityKeysAsync(requests, cancellationToken)
            .ConfigureAwait(false))
        {
            if (index >= input.Length)
                throw new InvalidDataException("Received more identity key responses than requests.");
            ServiceId account = input[index++].Account;
            yield return response.ResponseCase switch
            {
                KeysRpc.CheckIdentityKeyResponse.ResponseOneofCase.Matched => new(account, IdentityKeyCheckOutcome.Matched),
                KeysRpc.CheckIdentityKeyResponse.ResponseOneofCase.TargetNotFound => new(account, IdentityKeyCheckOutcome.AccountNotFound),
                KeysRpc.CheckIdentityKeyResponse.ResponseOneofCase.IdentityKey =>
                    new(account, IdentityKeyCheckOutcome.NewKey, DecodeIdentityKey(response.IdentityKey)),
                _ => throw new InvalidDataException("Missing identity key check result."),
            };
        }
        if (index != input.Length)
            throw new InvalidDataException("Received fewer identity key responses than requests.");
    }

    private static IdentityKey DecodeIdentityKey(ByteString value)
    {
        try
        {
            return IdentityKey.Deserialize(value.Span);
        }
        catch (SignalProtocolException error)
        {
            throw new InvalidDataException("Invalid identity key in the check response.", error);
        }
    }
}
