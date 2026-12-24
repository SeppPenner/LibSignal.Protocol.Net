// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/BackupAuthCheckRequest.kt,
// BackupV2AuthCheckResponse.kt and BackupV3AuthCheckResponse.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Text;
using LibSignal.Net;

namespace LibSignal.Service.Svr;

/// <summary>Reports the successful match and the permanently invalid backup credentials.</summary>
/// <typeparam name="T">The type of authorization returned for a match.</typeparam>
/// <param name="Match">The first matching credential, if any.</param>
/// <param name="Invalid">Invalid credentials encoded as Basic authorization values.</param>
public sealed record BackupAuthCheckResponse<T>(T? Match, IReadOnlyList<string> Invalid) where T : class
{
    /// <summary>Returns a description without authentication material.</summary>
    public override string ToString() => $"Backup credential check with {Invalid.Count} invalid credentials.";
}

internal sealed record BackupAuthCheckRequest(string? Number, IReadOnlyList<string> Tokens);

internal sealed record BackupAuthMatches<T>(Dictionary<string, T>? Matches);

internal sealed record Svr3AuthMatch(string? Status, byte[]? ShareSet);

internal static class BackupAuthCheckResponse
{
    internal static BackupAuthCheckResponse<TAuthorization> Read<TWire, TAuthorization>(Dictionary<string, TWire> matches,
        Func<TWire, string?> status, Func<EnclaveAuth, TWire, TAuthorization> authorization) where TAuthorization : class
    {
        TAuthorization? first = null;
        var invalid = new List<string>();
        foreach ((string token, TWire data) in matches)
        {
            if (data is null)
                continue;
            switch (status(data))
            {
                case "match" when first is null:
                    int separator = token.IndexOf(':', StringComparison.Ordinal);
                    if (separator < 0)
                        throw new MalformedServiceResponseException("The response contained malformed backup credentials.");
                    first = authorization(new EnclaveAuth(token[..separator], token[(separator + 1)..]), data);
                    break;
                case "invalid":
                    invalid.Add("Basic " + Convert.ToBase64String(Encoding.Latin1.GetBytes(token)));
                    break;
            }
        }

        return new(first, invalid.AsReadOnly());
    }
}
