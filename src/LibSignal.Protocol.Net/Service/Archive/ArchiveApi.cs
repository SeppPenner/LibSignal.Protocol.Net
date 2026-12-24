// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/ArchiveApiV2.kt and
// lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/archive/ArchiveServiceAccess.kt,
// ArchiveServiceAccessPair.kt, ArchiveServiceCredential.kt, ArchiveCredentialPresentation.kt and
// GetArchiveCdnCredentialsResponse.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Archive;

/// <summary>A serialized backup credential response issued for one day.</summary>
/// <param name="Credential">The serialized credential response.</param>
/// <param name="RedemptionTime">The redemption day as Unix epoch seconds.</param>
public sealed record ArchiveServiceCredential(ReadOnlyMemory<byte> Credential, ulong RedemptionTime);

/// <summary>Sets of credentials for reading or writing message and media archives.</summary>
/// <param name="Messages">The issued message archive credentials.</param>
/// <param name="Media">The issued media archive credentials.</param>
public sealed record ArchiveCredentials(IReadOnlyList<ArchiveServiceCredential> Messages, IReadOnlyList<ArchiveServiceCredential> Media);

/// <summary>Combines the issued credential, backup key and archive type.</summary>
/// <param name="Credential">The relevant credential issued by the archive service.</param>
/// <param name="Key">The message backup key or media root backup key.</param>
/// <param name="Type">The expected archive type.</param>
public sealed record ArchiveServiceAccess(ArchiveServiceCredential Credential, BackupKey Key, BackupCredentialType Type)
{
    /// <summary>Authenticates the credential and derives its anonymous request signer.</summary>
    public BackupAuthentication Authenticate(Aci aci, GenericServerPublicParams server)
    {
        var response = BackupAuthCredentialResponse.Deserialize(Credential.Credential.Span);
        var context = BackupAuthCredentialRequestContext.Create(Key, aci);
        var credential = context.Receive(response, server, Credential.RedemptionTime, Type);
        return new BackupAuthentication(credential, server, Key.DeriveEcKey(aci));
    }
}

/// <summary>The available permit and retry delay reported by the backup ID rotation endpoint.</summary>
/// <param name="HasPermitsRemaining">Whether the service has an available rotation permit.</param>
/// <param name="RetryAfterSeconds">The delay until another rotation attempt is allowed.</param>
public sealed record BackupIdRotationLimit(bool? HasPermitsRemaining, long? RetryAfterSeconds);

/// <summary>One object stored in the backup media archive.</summary>
/// <param name="Cdn">The CDN holding the media.</param>
/// <param name="MediaId">The encoded archive media identifier.</param>
/// <param name="ObjectLength">The length of the encrypted media object in bytes.</param>
public sealed record ArchiveMediaObject(uint Cdn, string MediaId, ulong ObjectLength);

/// <summary>A page of media returned by the archive service's chat endpoint.</summary>
/// <param name="StoredMediaObjects">The objects included in the page.</param>
/// <param name="Cursor">The cursor for the following page, if any.</param>
public sealed record ArchiveMediaPage(IReadOnlyList<ArchiveMediaObject>? StoredMediaObjects, string? Cursor);

/// <summary>Reserves backup IDs and manages authenticated and anonymous archive requests.</summary>
public sealed class ArchiveApi(SignalWebSocket authenticated, SignalGrpcClient anonymousGrpc, PushServiceSocket socket)
{
    /// <summary>Reserves backup IDs for the supplied archive keys.</summary>
    public async Task ReserveBackupIdsAsync(Aci aci, BackupKey? messageKey, BackupKey? mediaKey,
        CancellationToken cancellationToken = default)
    {
        static string? Request(Aci account, BackupKey? key) => key is null ? null :
            Convert.ToBase64String(BackupAuthCredentialRequestContext.Create(key, account).Request.Serialize());

        var response = await authenticated.SendJsonAsync(HttpMethod.Put, "/v1/archives/backupid", new
        {
            messagesBackupAuthCredentialRequest = Request(aci, messageKey),
            mediaBackupAuthCredentialRequest = Request(aci, mediaKey)
        }, null, cancellationToken).ConfigureAwait(false);
        ArchiveStatusException.EnsureSuccess(response, ArchiveOperation.ReserveId);
    }

    /// <summary>Fetches a week of backup credentials for each archive type.</summary>
    public async Task<ArchiveCredentials> GetCredentialsAsync(DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        long start = new DateTimeOffset(now.UtcDateTime.Date).ToUnixTimeSeconds();
        string path = FormattableString.Invariant(
            $"/v1/archives/auth?redemptionStartSeconds={start}&redemptionEndSeconds={start + 7 * 86400}");
        var response = await authenticated.RequestAsync(HttpMethod.Get, path,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        var body = ServiceResponseMapper.ReadJson<CredentialsResponse>(
            ArchiveStatusException.EnsureSuccess(response, ArchiveOperation.Credentials).Body);
        if (body.Credentials is null || !body.Credentials.TryGetValue("messages", out var messages) ||
            !body.Credentials.TryGetValue("media", out var media))
            throw new MalformedServiceResponseException("The response did not contain both sets of archive credentials.");

        try
        {
            return new(Read(messages), Read(media));
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("An archive credential was not valid base64.", error);
        }

        static ArchiveServiceCredential[] Read(IEnumerable<CredentialBody> values) =>
            values.Select(item => new ArchiveServiceCredential(ServiceResponseMapper.DecodeBase64(item.Credential), item.RedemptionTime)).ToArray();
    }

    /// <summary>Reads the account's backup ID rotation limit.</summary>
    public async Task<BackupIdRotationLimit> GetRotationLimitAsync(CancellationToken cancellationToken = default)
    {
        var response = await authenticated.RequestAsync(HttpMethod.Get, "/v1/archives/backupid/limits",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return ServiceResponseMapper.ReadJson<BackupIdRotationLimit>(
            ArchiveStatusException.EnsureSuccess(response, ArchiveOperation.RotationLimit).Body);
    }

    /// <summary>Registers the archive's public signing key.</summary>
    public Task SetPublicKeyAsync(BackupAuthentication authorization, CancellationToken cancellationToken = default) =>
        anonymousGrpc.SetBackupPublicKeyAsync(authorization, cancellationToken);

    /// <summary>Reads the message archive's CDN location.</summary>
    public Task<MessageBackupInfo> GetMessageBackupInfoAsync(BackupAuthentication authorization,
        CancellationToken cancellationToken = default) => anonymousGrpc.GetMessageBackupInfoAsync(authorization, cancellationToken);

    /// <summary>Reads information about the media archive.</summary>
    public Task<MediaBackupInfo> GetMediaBackupInfoAsync(BackupAuthentication authorization,
        CancellationToken cancellationToken = default) => anonymousGrpc.GetMediaBackupInfoAsync(authorization, cancellationToken);

    /// <summary>Fetches an upload form for the encrypted archive object.</summary>
    public Task<ChatUploadForm> GetUploadFormAsync(BackupAuthentication authorization, ulong length, bool media,
        CancellationToken cancellationToken = default) => anonymousGrpc.GetBackupUploadFormAsync(authorization, length, media,
            cancellationToken);

    /// <summary>Fetches the temporary request headers for reading the archive CDN.</summary>
    public Task<IReadOnlyDictionary<string, string>> GetCdnCredentialsAsync(BackupAuthentication authorization, uint cdn,
        CancellationToken cancellationToken = default) => anonymousGrpc.GetBackupCdnCredentialsAsync(authorization, cdn,
            cancellationToken);

    /// <summary>Downloads the encrypted message archive at the supplied CDN location.</summary>
    public Task DownloadMessageBackupAsync(MessageBackupInfo location, IReadOnlyDictionary<string, string> headers,
        Stream destination, long maximumSize, long offset = 0, CancellationToken cancellationToken = default) =>
        socket.DownloadAsync(location.Cdn,
            $"backups/{Uri.EscapeDataString(location.BackupDirectory)}/{Uri.EscapeDataString(location.BackupName)}",
            destination, maximumSize, offset, headers, cancellationToken: cancellationToken);

    /// <summary>Lists one page of stored backup media.</summary>
    public Task<BackupMediaPage> ListMediaAsync(BackupAuthentication authorization, uint? limit = null, string? cursor = null,
        CancellationToken cancellationToken = default) => anonymousGrpc.ListBackupMediaAsync(authorization, cursor, limit,
            cancellationToken);

    /// <summary>Lists one archive media page through the Android-compatible chat endpoint.</summary>
    public async Task<ArchiveMediaPage> ListMediaPageAsync(SignalWebSocket anonymous, BackupAuthentication authorization,
        uint limit, string? cursor = null, CancellationToken cancellationToken = default)
    {
        if (anonymous.IsIdentified)
            throw new ArgumentException("Archive listing requires an anonymous chat connection.", nameof(anonymous));
        string path = FormattableString.Invariant($"/v1/archives/media?limit={limit}");
        if (!string.IsNullOrEmpty(cursor))
            path += "&cursor=" + Uri.EscapeDataString(cursor);
        var presentation = authorization.Present();
        var headers = new Dictionary<string, string>
        {
            ["X-Signal-ZK-Auth"] = Convert.ToBase64String(presentation.Presentation.Span),
            ["X-Signal-ZK-Auth-Signature"] = Convert.ToBase64String(presentation.PresentationSignature.Span)
        };
        ChatResponse response = await anonymous.RequestAsync(HttpMethod.Get, path, headers: headers,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        return ServiceResponseMapper.ReadJson<ArchiveMediaPage>(
            ArchiveStatusException.EnsureSuccess(response, ArchiveOperation.ListMedia).Body);
    }

    /// <summary>Copies encrypted media into the archive and reports the result for each requested item.</summary>
    public IAsyncEnumerable<CopyBackupMediaOutcome> CopyMediaAsync(BackupAuthentication authorization,
        IEnumerable<CopyBackupMediaItem> items, CancellationToken cancellationToken = default) =>
        anonymousGrpc.CopyBackupMediaAsync(authorization, items, cancellationToken);

    /// <summary>Deletes the listed archive media objects.</summary>
    public IAsyncEnumerable<DeleteBackupMediaItem> DeleteMediaAsync(BackupAuthentication authorization,
        IEnumerable<DeleteBackupMediaItem> items, CancellationToken cancellationToken = default) =>
        anonymousGrpc.DeleteBackupMediaAsync(authorization, items, cancellationToken);

    /// <summary>Refreshes the lifetime of the backup archive.</summary>
    public Task RefreshAsync(BackupAuthentication authorization, CancellationToken cancellationToken = default) =>
        anonymousGrpc.RefreshBackupAsync(authorization, cancellationToken);

    /// <summary>Deletes the backup archive.</summary>
    public Task DeleteAsync(BackupAuthentication authorization, CancellationToken cancellationToken = default) =>
        anonymousGrpc.DeleteBackupAsync(authorization, cancellationToken);

    /// <summary>Gets the credentials for the archive's attested SVRB service.</summary>
    public Task<EnclaveAuth> GetSvrbAuthorizationAsync(BackupAuthentication authorization,
        CancellationToken cancellationToken = default) => anonymousGrpc.GetBackupSvrbCredentialsAsync(authorization, cancellationToken);

    private sealed record CredentialsResponse(Dictionary<string, CredentialBody[]>? Credentials);
    private sealed record CredentialBody(string? Credential, ulong RedemptionTime);
}
