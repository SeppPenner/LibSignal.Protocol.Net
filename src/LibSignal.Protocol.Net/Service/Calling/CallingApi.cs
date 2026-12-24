// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/CallingApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Service.Messages;
using LibSignal.Service.Proto.Calls;
using LibSignal.Service.WebSocket;
using LibSignal.ZkGroup;

namespace LibSignal.Service.Calling;

/// <summary>Accesses the Android calling endpoints over authenticated and anonymous transports.</summary>
public sealed class CallingApi(SignalWebSocket authenticated, SignalWebSocket unauthenticated, PushServiceSocket socket)
{
    /// <summary>Submits the Android call quality survey protobuf on the anonymous connection.</summary>
    public async Task SubmitCallQualitySurveyAsync(SubmitCallQualitySurveyRequest survey, CancellationToken cancellationToken = default)
    {
        var response = await unauthenticated.RequestAsync(HttpMethod.Put, "/v1/call_quality_survey", survey.ToByteArray(),
            new Dictionary<string, string> { ["Content-Type"] = "application/octet-stream" }, cancellationToken).ConfigureAwait(false);
        ServiceResponseMapper.EnsureStatus(response, 204);
    }

    /// <summary>Gets the TURN relay addresses and credentials for a direct call.</summary>
    public async Task<IReadOnlyList<TurnServerInfo>> GetTurnServerInfoAsync(CancellationToken cancellationToken = default)
    {
        var response = await authenticated.RequestJsonAsync<GetCallingRelaysResponse>(HttpMethod.Get,
            "/v2/calling/relays", cancellationToken: cancellationToken).ConfigureAwait(false);
        return response.Relays ?? [];
    }

    /// <summary>Requests a blinded credential for creating a call link.</summary>
    public async Task<CreateCallLinkCredentialResponse> CreateCallLinkCredentialAsync(CreateCallLinkCredentialRequest request,
        CancellationToken cancellationToken = default)
    {
        var response = await authenticated.RequestJsonAsync<CreateCallLinkAuthResponse>(HttpMethod.Post,
            "/v1/call-link/create-auth?v101=true", CreateCallLinkAuthRequest.Create(request),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        try
        {
            return response.DecodeCredential();
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("The response did not contain a valid call link credential.", error);
        }
    }

    /// <summary>Sends an absolute HTTP request on behalf of the calling infrastructure.</summary>
    public Task<CallingResponse> MakeCallingRequestAsync(ulong requestId, Uri address, HttpMethod method,
        IReadOnlyList<KeyValuePair<string, string>>? headers = null, ReadOnlyMemory<byte>? body = null,
        CancellationToken cancellationToken = default) =>
        socket.MakeCallingRequestAsync(requestId, address, method, headers, body, cancellationToken);
}
