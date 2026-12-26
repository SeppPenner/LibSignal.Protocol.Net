// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/{api,grpc}/backups.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.ZkGroup;
using Backup = LibSignal.Net.Grpc.Backups;
using Errors = LibSignal.Net.Grpc.Errors;

namespace LibSignal.Net;

/// <summary>Creates signed presentations for backup service requests.</summary>
public sealed class BackupAuthentication
{
    private readonly BackupAuthCredential credential;
    private readonly GenericServerPublicParams server;
    private readonly PrivateKey signingKey;
    private readonly RandomNumberGenerator? random;

    /// <summary>Uses the supplied issued credential, server parameters and backup signing key.</summary>
    public BackupAuthentication(BackupAuthCredential credential, GenericServerPublicParams server, PrivateKey signingKey)
        : this(credential, server, signingKey, null) { }

    internal BackupAuthentication(BackupAuthCredential credential, GenericServerPublicParams server, PrivateKey signingKey,
        RandomNumberGenerator? random)
    {
        this.credential = credential ?? throw new ArgumentNullException(nameof(credential));
        this.server = server ?? throw new ArgumentNullException(nameof(server));
        this.signingKey = signingKey ?? throw new ArgumentNullException(nameof(signingKey));
        this.random = random;
    }

    /// <summary>The entitlement authenticated by the archive credential.</summary>
    public BackupLevel Level => credential.Level;

    internal PublicKey SigningPublicKey => signingKey.GetPublicKey();

    internal Backup.SignedPresentation Present()
    {
        Span<byte> randomness = stackalloc byte[32];
        if (random is null)
            RandomNumberGenerator.Fill(randomness);
        else
            random.GetBytes(randomness);
        byte[] presentation = credential.Present(server, randomness).Serialize();
        return new Backup.SignedPresentation
        {
            Presentation = ByteString.CopyFrom(presentation),
            PresentationSignature = ByteString.CopyFrom(signingKey.CalculateSignature(presentation, random)),
        };
    }
}

/// <summary>The backup credential or its signature was rejected by the service.</summary>
public sealed class BackupAuthenticationException : IOException
{
    internal BackupAuthenticationException(Exception? inner = null) : base("The backup service rejected the signed credential.", inner) { }
}

/// <summary>The uploaded object exceeds the backup service's size limit.</summary>
public sealed class BackupUploadTooLargeException : IOException
{
    internal BackupUploadTooLargeException() : base("The backup upload exceeds the service's size limit.") { }
}

/// <summary>A backup receipt could not be redeemed.</summary>
public sealed class BackupReceiptException : IOException
{
    internal BackupReceiptException(bool backupIdMissing) : base(backupIdMissing
        ? "The account has no backup ID." : "The backup receipt is invalid or expired.") => BackupIdMissing = backupIdMissing;

    /// <summary>Whether the account was missing its backup ID.</summary>
    public bool BackupIdMissing { get; }
}

/// <summary>The CDN location reserved for a message backup.</summary>
/// <param name="BackupDirectory">The backup's base directory on the CDN.</param>
/// <param name="Cdn">The CDN number.</param>
/// <param name="BackupName">The backup's name within the directory.</param>
public sealed record MessageBackupInfo(string BackupDirectory, uint Cdn, string BackupName);

/// <summary>The CDN directory and storage use for backup media.</summary>
/// <param name="BackupDirectory">The backup's base directory.</param>
/// <param name="MediaDirectory">The media directory within the backup.</param>
/// <param name="UsedSpace">The number of bytes of storage used by media.</param>
public sealed record MediaBackupInfo(string BackupDirectory, string MediaDirectory, ulong UsedSpace);

/// <summary>A single stored backup media object.</summary>
/// <param name="Cdn">The CDN number.</param>
/// <param name="MediaId">The 15-byte media ID.</param>
/// <param name="ObjectLength">The length of the stored object in bytes.</param>
public sealed record BackupMediaEntry(uint Cdn, ByteString MediaId, ulong ObjectLength);

/// <summary>A page of stored backup media objects.</summary>
/// <param name="Items">The media objects in the page.</param>
/// <param name="BackupDirectory">The backup's base directory.</param>
/// <param name="MediaDirectory">The media directory within the backup.</param>
/// <param name="Cursor">The cursor for the next page, when present.</param>
public sealed record BackupMediaPage(IReadOnlyList<BackupMediaEntry> Items, string BackupDirectory, string MediaDirectory, string? Cursor);

/// <summary>An attachment to copy from a CDN into the backup.</summary>
/// <param name="SourceCdn">The source CDN number.</param>
/// <param name="SourceKey">The source object key.</param>
/// <param name="ObjectLength">The source object length in bytes.</param>
/// <param name="MediaId">The target 15-byte media ID.</param>
/// <param name="EncryptionKey">The 64-byte combined HMAC and AES key from the backup key derivation.</param>
public sealed record CopyBackupMediaItem(uint SourceCdn, string SourceKey, ulong ObjectLength, ByteString MediaId, ByteString EncryptionKey);

/// <summary>A backup media object identified by CDN and ID.</summary>
/// <param name="Cdn">The CDN number.</param>
/// <param name="MediaId">The 15-byte media ID.</param>
public sealed record DeleteBackupMediaItem(uint Cdn, ByteString MediaId);

/// <summary>A service failure applying to one media copy item.</summary>
public enum CopyBackupMediaFailure
{
    /// <summary>The attachment could not be located.</summary>
    SourceNotFound,
    /// <summary>The attachment had a different length.</summary>
    WrongSourceLength,
    /// <summary>The account ran out of backup storage.</summary>
    OutOfSpace,
}

/// <summary>The service's result for a single media copy.</summary>
/// <param name="MediaId">The media ID from the request.</param>
/// <param name="Cdn">The target CDN on success.</param>
/// <param name="Failure">The copy error on failure.</param>
public sealed record CopyBackupMediaOutcome(ByteString MediaId, uint? Cdn, CopyBackupMediaFailure? Failure);

public sealed partial class SignalGrpcClient
{
    private const int BackupMediaChunkSize = 1000;

    /// <summary>Registers the public key for the backup credential.</summary>
    public async Task SetBackupPublicKeyAsync(BackupAuthentication auth, CancellationToken cancellationToken = default)
    {
        var response = await SetPublicKeyAsync(new Backup.SetPublicKeyRequest
        {
            SignedPresentation = PresentBackupAuth(auth),
            PublicKey = ByteString.CopyFrom(auth.SigningPublicKey.Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        ReadBackupResult(response.Success, response.FailedAuthentication);
    }

    /// <summary>Fetches the required headers for accessing a backup CDN.</summary>
    public async Task<IReadOnlyDictionary<string, string>> GetBackupCdnCredentialsAsync(BackupAuthentication auth, uint cdn,
        CancellationToken cancellationToken = default)
    {
        var response = await GetCdnCredentialsAsync(new Backup.GetCdnCredentialsRequest
        {
            SignedPresentation = PresentBackupAuth(auth), Cdn = cdn,
        }, cancellationToken).ConfigureAwait(false);
        return new ReadOnlyDictionary<string, string>(ReadBackupResult(response.CdnCredentials, response.FailedAuthentication).Headers);
    }

    /// <summary>Fetches Secure Value Recovery credentials for the backup.</summary>
    public async Task<EnclaveAuth> GetBackupSvrbCredentialsAsync(BackupAuthentication auth, CancellationToken cancellationToken = default)
    {
        var response = await GetSvrBCredentialsAsync(new Backup.GetSvrBCredentialsRequest
        {
            SignedPresentation = PresentBackupAuth(auth),
        }, cancellationToken).ConfigureAwait(false);
        var credentials = ReadBackupResult(response.SvrbCredentials, response.FailedAuthentication);
        return new EnclaveAuth(credentials.Username, credentials.Password);
    }

    /// <summary>Refreshes the lifetime of backup data on the service.</summary>
    public async Task RefreshBackupAsync(BackupAuthentication auth, CancellationToken cancellationToken = default)
    {
        var response = await RefreshAsync(new Backup.RefreshRequest { SignedPresentation = PresentBackupAuth(auth) },
            cancellationToken).ConfigureAwait(false);
        ReadBackupResult(response.Success, response.FailedAuthentication);
    }

    /// <summary>Schedules all data under the backup ID for deletion.</summary>
    public async Task DeleteBackupAsync(BackupAuthentication auth, CancellationToken cancellationToken = default)
    {
        var response = await DeleteAllAsync(new Backup.DeleteAllRequest { SignedPresentation = PresentBackupAuth(auth) },
            cancellationToken).ConfigureAwait(false);
        ReadBackupResult(response.Success, response.FailedAuthentication);
    }

    /// <summary>Gets the message backup's CDN location.</summary>
    public async Task<MessageBackupInfo> GetMessageBackupInfoAsync(BackupAuthentication auth, CancellationToken cancellationToken = default)
    {
        var response = await GetMessageBackupInfoAsync(new Backup.GetBackupInfoRequest { SignedPresentation = PresentBackupAuth(auth) },
            cancellationToken).ConfigureAwait(false);
        var info = ReadBackupResult(response.BackupInfo, response.FailedAuthentication);
        return new MessageBackupInfo(info.BackupDir, info.Cdn, info.BackupName);
    }

    /// <summary>Gets the backup media directory and its used storage.</summary>
    public async Task<MediaBackupInfo> GetMediaBackupInfoAsync(BackupAuthentication auth, CancellationToken cancellationToken = default)
    {
        var response = await GetMediaBackupInfoAsync(new Backup.GetBackupInfoRequest { SignedPresentation = PresentBackupAuth(auth) },
            cancellationToken).ConfigureAwait(false);
        var info = ReadBackupResult(response.BackupInfo, response.FailedAuthentication);
        return new MediaBackupInfo(info.BackupDir, info.MediaDir, info.UsedSpace);
    }

    /// <summary>Gets the CDN form for uploading a message backup or media object.</summary>
    public async Task<ChatUploadForm> GetBackupUploadFormAsync(BackupAuthentication auth, ulong size, bool media = false,
        CancellationToken cancellationToken = default)
    {
        var request = new Backup.GetUploadFormRequest { SignedPresentation = PresentBackupAuth(auth), UploadLength = size };
        if (media)
            request.Media = new();
        else
            request.Messages = new();
        var response = await GetBackupUploadFormAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.ExceedsMaxUploadLength is not null)
            throw new BackupUploadTooLargeException();
        return ChatConnection.ParseUploadForm(ReadBackupResult(response.UploadForm, response.FailedAuthentication));
    }

    /// <summary>Retrieves a page of backup media and preserves the presence of the next page cursor.</summary>
    public async Task<BackupMediaPage> ListBackupMediaAsync(BackupAuthentication auth, string? cursor = null, uint? limit = null,
        CancellationToken cancellationToken = default)
    {
        var request = new Backup.ListMediaRequest { SignedPresentation = PresentBackupAuth(auth) };
        if (cursor is not null)
            request.Cursor = cursor;
        if (limit is { } pageSize)
            request.Limit = pageSize;
        var response = await ListMediaAsync(request, cancellationToken).ConfigureAwait(false);
        var page = ReadBackupResult(response.ListResult, response.FailedAuthentication);
        var items = page.Page.Select(entry => new BackupMediaEntry(entry.Cdn, ParseBackupMediaId(entry.MediaId), entry.Length)).ToArray();
        return new BackupMediaPage(Array.AsReadOnly(items), page.BackupDir, page.MediaDir, page.HasCursor ? page.Cursor : null);
    }

    /// <summary>Copies backup media in batches of up to 1000 objects and reports each copy outcome.</summary>
    public async IAsyncEnumerable<CopyBackupMediaOutcome> CopyBackupMediaAsync(BackupAuthentication auth, IEnumerable<CopyBackupMediaItem> items,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        var presentation = PresentBackupAuth(auth);
        foreach (var chunk in items.Chunk(BackupMediaChunkSize))
        {
            var request = new Backup.CopyMediaRequest { SignedPresentation = presentation };
            request.Items.AddRange(chunk.Select(item =>
            {
                ValidateBackupMediaId(item.MediaId);
                if (item.EncryptionKey.Length != 64)
                    throw new ArgumentException("Expected a 64-byte combined media key.", nameof(items));
                return new Backup.CopyMediaItem
                {
                    SourceAttachmentCdn = item.SourceCdn, SourceKey = item.SourceKey, ObjectLength = item.ObjectLength,
                    MediaId = item.MediaId, HmacKey = ByteString.CopyFrom(item.EncryptionKey.Span[..32]),
                    EncryptionKey = ByteString.CopyFrom(item.EncryptionKey.Span[32..]),
                };
            }));
            await foreach (var reply in ReadBackupMediaChunkAsync(CopyMediaAsync(request, cancellationToken), cancellationToken)
                .ConfigureAwait(false))
            {
                ByteString id = ParseBackupMediaId(reply.MediaId);
                yield return reply.ResponseCase switch
                {
                    Backup.CopyMediaResponse.ResponseOneofCase.Success => new(id, reply.Success.Cdn, null),
                    Backup.CopyMediaResponse.ResponseOneofCase.SourceNotFound => new(id, null, CopyBackupMediaFailure.SourceNotFound),
                    Backup.CopyMediaResponse.ResponseOneofCase.WrongSourceLength => new(id, null, CopyBackupMediaFailure.WrongSourceLength),
                    Backup.CopyMediaResponse.ResponseOneofCase.OutOfSpace => new(id, null, CopyBackupMediaFailure.OutOfSpace),
                    _ => throw new InvalidDataException("Missing backup media copy response."),
                };
            }
        }
    }

    /// <summary>Deletes backup media in batches of up to 1000 objects and reports the items the service deleted.</summary>
    public async IAsyncEnumerable<DeleteBackupMediaItem> DeleteBackupMediaAsync(BackupAuthentication auth, IEnumerable<DeleteBackupMediaItem> items,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        var presentation = PresentBackupAuth(auth);
        foreach (var chunk in items.Chunk(BackupMediaChunkSize))
        {
            var request = new Backup.DeleteMediaRequest { SignedPresentation = presentation };
            request.Items.AddRange(chunk.Select(item =>
            {
                ValidateBackupMediaId(item.MediaId);
                return new Backup.DeleteMediaItem { Cdn = item.Cdn, MediaId = item.MediaId };
            }));
            await foreach (var reply in ReadBackupMediaChunkAsync(DeleteMediaAsync(request, cancellationToken), cancellationToken)
                .ConfigureAwait(false))
            {
                var deleted = reply.DeletedItem ?? throw new InvalidDataException("Missing deleted backup media item.");
                yield return new DeleteBackupMediaItem(deleted.Cdn, ParseBackupMediaId(deleted.MediaId));
            }
        }
    }

    /// <summary>Redeems a receipt presentation for the authenticated account's backup.</summary>
    public async Task RedeemBackupReceiptAsync(ReceiptCredentialPresentation presentation, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(presentation);
        var response = await RedeemBackupReceiptAsync(new Backup.RedeemReceiptRequest
        {
            Presentation = ByteString.CopyFrom(presentation.Serialize()),
        }, cancellationToken).ConfigureAwait(false);
        if (response.Success is not null)
            return;
        if (response.AccountMissingCommitment is not null)
            throw new BackupReceiptException(true);
        if (response.InvalidReceipt is not null)
            throw new BackupReceiptException(false);
        throw new InvalidDataException("Missing backup receipt response.");
    }

    private static Backup.SignedPresentation PresentBackupAuth(BackupAuthentication auth)
    {
        ArgumentNullException.ThrowIfNull(auth);
        return auth.Present();
    }

    private static T ReadBackupResult<T>(T? result, Errors.FailedZkAuthentication? rejection) where T : class => result ??
        (rejection is not null ? throw new BackupAuthenticationException() : throw new InvalidDataException("Missing backup response."));

    private static ByteString ParseBackupMediaId(ByteString id) => id.Length == BackupKey.MediaIdLength
        ? id : throw new InvalidDataException(FormattableString.Invariant($"Invalid backup media ID length ({id.Length} bytes)."));

    private static void ValidateBackupMediaId(ByteString id)
    {
        ArgumentNullException.ThrowIfNull(id);
        if (id.Length != BackupKey.MediaIdLength)
            throw new ArgumentException("Expected a 15-byte backup media ID.", nameof(id));
    }

    private static async IAsyncEnumerable<T> ReadBackupMediaChunkAsync<T>(IAsyncEnumerable<T> replies,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await using var items = replies.GetAsyncEnumerator(cancellationToken);
        while (true)
        {
            try
            {
                if (!await items.MoveNextAsync().ConfigureAwait(false))
                    yield break;
            }
            catch (SignalGrpcException error) when (error.ServerReason == "STREAM_CLOSED")
            {
                var details = error.Details.Where(detail => SignalGrpcStatus.IsType(detail,
                    Backup.BackupStreamClosed.Descriptor.FullName)).ToArray();
                if (details.Length == 0)
                    throw new InvalidDataException("Missing backup stream closure reason.", error);
                if (details.Length > 1)
                    throw new InvalidDataException("Ambiguous backup stream closure detail.", error);
                Backup.BackupStreamClosed closure;
                try
                {
                    closure = Backup.BackupStreamClosed.Parser.ParseFrom(details[0].Value);
                }
                catch (InvalidProtocolBufferException parseError)
                {
                    throw new InvalidDataException("Malformed backup stream closure detail.", parseError);
                }
                if (closure.FailedAuthentication is not null)
                    throw new BackupAuthenticationException(error);
                throw new InvalidDataException("Missing backup stream closure reason.", error);
            }
            yield return items.Current;
        }
    }
}
