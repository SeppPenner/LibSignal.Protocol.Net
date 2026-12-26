// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/cds/CdsiV2Service.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Cds;

/// <summary>Discovers registered users through an attested CDSI connection.</summary>
public sealed class CdsiV2Service
{
    private readonly Func<EnclaveAuth, CancellationToken, Task<CdsiClient>> connect;

    /// <summary>Uses the CDSI service configured in the selected Signal network.</summary>
    public CdsiV2Service(SignalNetwork network) : this(network.ConnectCdsiAsync) { }

    /// <summary>Uses the supplied connection factory for an authenticated CDSI client.</summary>
    public CdsiV2Service(Func<EnclaveAuth, CancellationToken, Task<CdsiClient>> connect) =>
        this.connect = connect ?? throw new ArgumentNullException(nameof(connect));

    /// <summary>Fetches the short-lived CDSI credentials for the authenticated account.</summary>
    public static Task<EnclaveAuth> GetAuthorizationAsync(SignalWebSocket authenticated,
        CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<EnclaveAuth>(HttpMethod.Get, "/v2/directory/auth", cancellationToken: cancellationToken);

    /// <summary>Looks up matching users, persisting the new token before acknowledging it to the service.</summary>
    public async Task<CdsiLookupResponse> GetRegisteredUsersAsync(EnclaveAuth credentials, CdsiLookupRequest request,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task> saveToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(saveToken);
        await using CdsiClient client = await connect(credentials, cancellationToken).ConfigureAwait(false);
        byte[] token = await client.SendRequestAsync(request, cancellationToken).ConfigureAwait(false);
        await saveToken(token, cancellationToken).ConfigureAwait(false);
        return await client.CollectAsync(cancellationToken).ConfigureAwait(false);
    }
}
