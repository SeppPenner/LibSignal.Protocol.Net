// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/CertificateApi.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Service.Keys;
using LibSignal.Service.WebSocket;

namespace LibSignal.Service.Account;

/// <summary>Fetches sealed sender delivery certificates from the chat service.</summary>
public sealed class CertificateApi(SignalWebSocket authenticated)
{
    /// <summary>Fetches the serialized certificate with the requested phone number visibility.</summary>
    public async Task<byte[]> GetSenderCertificateAsync(bool includePhoneNumber, CancellationToken cancellationToken = default)
    {
        string path = includePhoneNumber ? "/v1/certificate/delivery" : "/v1/certificate/delivery?includeE164=false";
        var wire = await authenticated.RequestJsonAsync<CertificateResponse>(HttpMethod.Get, path,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        try
        {
            return KeysApi.Decode(wire.Certificate);
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("The response did not contain a base64-encoded certificate.", error);
        }
    }

    private sealed record CertificateResponse(string? Certificate);
}
