// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/storage/StorageServiceApi.kt,
// StorageAuthResponse.kt and internal/push/PushServiceSocket.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Service.Proto.Storage;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Storage;

/// <summary>Accesses the account's encrypted storage service manifest and records.</summary>
public sealed class StorageServiceApi(SignalWebSocket authenticated, PushServiceSocket socket)
{
    /// <summary>Fetches the Basic authorization value for requests to the storage service.</summary>
    public async Task<string> GetAuthAsync(CancellationToken cancellationToken = default)
    {
        StorageCredentials credentials = await authenticated.RequestJsonAsync<StorageCredentials>(
            HttpMethod.Get, "/v1/storage/auth", cancellationToken: cancellationToken).ConfigureAwait(false);
        return credentials.Username is not null && credentials.Password is not null
            ? SignalCredentials.BasicAuthorization(credentials.Username, credentials.Password)
            : throw new MalformedServiceResponseException("The storage response is missing credentials.");
    }

    /// <summary>Fetches the current storage manifest, returning null when it has not been created.</summary>
    public async Task<StorageManifest?> GetManifestAsync(string authorization, CancellationToken cancellationToken = default)
    {
        ChatResponse response = await socket.RequestStorageAsync(HttpMethod.Get, "/v1/storage/manifest",
            authorization, null, null, cancellationToken).ConfigureAwait(false);
        return response.StatusCode == 404 ? null :
            ServiceResponseMapper.ReadProto(ServiceResponseMapper.EnsureStatus(response, 200).Body, StorageManifest.Parser);
    }

    /// <summary>Fetches the current manifest if it differs from the supplied version.</summary>
    public async Task<StorageManifest?> GetManifestIfDifferentAsync(string authorization, ulong version,
        CancellationToken cancellationToken = default)
    {
        ChatResponse response = await socket.RequestStorageAsync(HttpMethod.Get,
            FormattableString.Invariant($"/v1/storage/manifest/version/{version}"), authorization, null, null,
            cancellationToken).ConfigureAwait(false);
        return response.StatusCode == 204 ? null :
            ServiceResponseMapper.ReadProto(ServiceResponseMapper.EnsureStatus(response, 200).Body, StorageManifest.Parser);
    }

    /// <summary>Reads the encrypted records listed in the operation.</summary>
    public async Task<StorageItems> ReadItemsAsync(string authorization, ReadOperation operation,
        CancellationToken cancellationToken = default)
    {
        ChatResponse response = await socket.RequestStorageAsync(HttpMethod.Put, "/v1/storage/read", authorization,
            operation, null, cancellationToken).ConfigureAwait(false);
        return ServiceResponseMapper.ReadProto(ServiceResponseMapper.EnsureStatus(response, 200).Body, StorageItems.Parser);
    }

    /// <summary>Writes encrypted records and the next manifest version.</summary>
    public async Task WriteItemsAsync(string authorization, WriteOperation operation, CancellationToken cancellationToken = default)
    {
        ChatResponse response = await socket.RequestStorageAsync(HttpMethod.Put, "/v1/storage?sendRemoteManifestOnConflict=false",
            authorization, operation, null, cancellationToken).ConfigureAwait(false);
        ServiceResponseMapper.EnsureStatus(response, 200);
    }

    /// <summary>Checks reachability of the storage service.</summary>
    public async Task PingAsync(CancellationToken cancellationToken = default)
    {
        ChatResponse response = await socket.RequestStorageAsync(HttpMethod.Get, "/ping", null, null, null, cancellationToken)
            .ConfigureAwait(false);
        if (response.StatusCode is < 200 or >= 300 || response.StatusCode == 204)
            throw new ServiceStatusException(response);
    }

    private sealed record StorageCredentials(string? Username, string? Password);
}
