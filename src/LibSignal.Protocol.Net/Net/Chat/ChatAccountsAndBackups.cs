// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/ws/{profiles,usernames,backups,messages}.rs and rust/net/chat/src/grpc/{usernames,backups,messages}.rs
// (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Usernames;
using Acct = LibSignal.Net.Grpc.Account;
using Attach = LibSignal.Net.Grpc.Attachments;
using Backup = LibSignal.Net.Grpc.Backups;
using Common = LibSignal.Net.Grpc.Common;

namespace LibSignal.Net;

/// <summary>A CDN upload destination and the headers required by that destination.</summary>
/// <param name="Cdn">The CDN number.</param>
/// <param name="Key">The uploaded object's key.</param>
/// <param name="Headers">The headers for the signed upload.</param>
/// <param name="UploadLocation">The signed location whose path and query are sent to the configured CDN authority.</param>
public sealed record ChatUploadForm(uint Cdn, string Key, IReadOnlyDictionary<string, string> Headers, Uri UploadLocation);

public sealed partial class ChatConnection
{
    /// <summary>Checks whether the given service identifier belongs to a registered account.</summary>
    public async Task<bool> AccountExistsAsync(ServiceId id, CancellationToken cancellationToken = default)
    {
        RequireAuthentication(false);
        if (GrpcFor("grpc.AccountsAnonymousCheckAccountExistence.2") is { } grpc)
            return await grpc.CheckAccountExistenceAsync(id, cancellationToken).ConfigureAwait(false);

        var response = await SendAsync(HttpMethod.Head, $"/v1/accounts/account/{id}", cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return response.StatusCode switch
        {
            200 => true,
            404 => false,
            _ => throw new ChatResponseException(response),
        };
    }

    /// <summary>Resolves a username hash to an ACI.</summary>
    public async Task<Aci?> LookupUsernameHashAsync(ReadOnlyMemory<byte> hash, CancellationToken cancellationToken = default)
    {
        RequireAuthentication(false);
        if (hash.Length != 32)
            throw new ArgumentException("Expected a 32-byte username hash.", nameof(hash));

        if (GrpcFor("grpc.AccountsAnonymousLookupUsernameHash") is { } grpc)
            return await LookupUsernameHashGrpcAsync(grpc, hash, cancellationToken).ConfigureAwait(false);

        var response = await SendAsync(HttpMethod.Get, "/v1/accounts/username_hash/" + ChatKeyTransparency.Base64Url(hash.Span),
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == 404)
            return null;
        using var json = ParseJson(response);
        return Aci.Parse(json.RootElement.GetProperty("uuid").GetString() ?? "")
            ?? throw new InvalidDataException("A username must resolve to an ACI.");
    }

    internal static async Task<Aci?> LookupUsernameHashGrpcAsync(SignalGrpcClient client, ReadOnlyMemory<byte> hash,
        CancellationToken cancellationToken)
    {
        var result = await client.LookupUsernameHashAsync(
            new Acct.LookupUsernameHashRequest { UsernameHash = ByteString.CopyFrom(hash.Span) }, cancellationToken).ConfigureAwait(false);
        return result.NotFound is not null ? null : ParseGrpcServiceId(result.ServiceIdentifier).AsAci()
            ?? throw new InvalidDataException("A username must resolve to an ACI.");
    }

    /// <summary>Fetches, authenticates and decrypts a username link.</summary>
    public async Task<Username?> LookupUsernameLinkAsync(Guid handle, ReadOnlyMemory<byte> entropy,
        CancellationToken cancellationToken = default)
    {
        RequireAuthentication(false);
        if (entropy.Length != UsernameLink.EntropySize)
            throw new ArgumentException("Expected 32 bytes of username link entropy.", nameof(entropy));
        byte[] ciphertext;
        if (GrpcFor("grpc.AccountsAnonymousLookupUsernameLink.2") is { } grpc)
        {
            var result = await grpc.LookupUsernameLinkAsync(
                new Acct.LookupUsernameLinkRequest { UsernameLinkHandle = ByteString.CopyFrom(handle.ToByteArray(true)) },
                cancellationToken).ConfigureAwait(false);
            if (result.NotFound is not null)
                return null;
            if (result.ResponseCase != Acct.LookupUsernameLinkResponse.ResponseOneofCase.UsernameCiphertext)
                throw new InvalidDataException("Missing username link response.");
            ciphertext = result.UsernameCiphertext.ToByteArray();
        }
        else
        {
            var response = await SendAsync(HttpMethod.Get, $"/v1/accounts/username_link/{handle:D}",
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == 404)
                return null;
            using var json = ParseJson(response);
            string encoded = json.RootElement.GetProperty("usernameLinkEncryptedValue").GetString()
                ?? throw new InvalidDataException("Missing encrypted username.");
            ciphertext = Convert.FromBase64String(encoded.Replace('-', '+').Replace('_', '/')
                .PadRight((encoded.Length + 3) / 4 * 4, '='));
        }
        return Username.Parse(new UsernameLink(entropy.Span, ciphertext).Decrypt());
    }

    /// <summary>Gets a signed upload form for a message attachment.</summary>
    public async Task<ChatUploadForm> GetAttachmentUploadFormAsync(ulong size, CancellationToken cancellationToken = default)
    {
        RequireAuthentication(true);
        if (GrpcFor("grpc.AttachmentsGetUploadForm") is { } grpc)
        {
            var response = await grpc.CallCoreAsync("/org.signal.chat.attachments.Attachments/GetUploadForm",
                new Attach.GetUploadFormRequest { UploadLength = size }, Attach.GetUploadFormResponse.Parser,
                false, cancellationToken).ConfigureAwait(false);
            if (response.ExceedsMaxUploadLength is not null)
                throw GrpcResponseError(413);
            return ParseUploadForm(response.UploadForm);
        }

        var ws = await SendAsync(HttpMethod.Get, string.Create(CultureInfo.InvariantCulture,
            $"/v4/attachments/form/upload?uploadLength={size}"), cancellationToken: cancellationToken).ConfigureAwait(false);
        if (ws.StatusCode == 413)
            throw new ChatResponseException(ws, ChatFailureKind.ServiceSpecific);
        if (ws.StatusCode == 428 && ReadRateLimitChallenge(ws) is { } challenge)
            throw challenge;
        return ParseUploadForm(ws);
    }

    /// <summary>Gets a signed upload form for an encrypted message backup or backup media object.</summary>
    public async Task<ChatUploadForm> GetBackupUploadFormAsync(Backup.SignedPresentation authentication, ulong size,
        bool media = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authentication);
        RequireAuthentication(false);
        if (GrpcFor("grpc.BackupsAnonymousGetUploadForm") is { } grpc)
        {
            var request = new Backup.GetUploadFormRequest { UploadLength = size, SignedPresentation = authentication };
            if (media)
                request.Media = new Backup.GetUploadFormRequest.Types.MediaUploadType();
            else
                request.Messages = new Backup.GetUploadFormRequest.Types.MessagesUploadType();
            var response = await grpc.GetBackupUploadFormAsync(request, cancellationToken).ConfigureAwait(false);
            if (response.FailedAuthentication is not null)
                throw GrpcResponseError(403);
            if (response.ExceedsMaxUploadLength is not null)
                throw GrpcResponseError(413);
            return ParseUploadForm(response.UploadForm);
        }

        var headers = new Dictionary<string, string>
        {
            ["x-signal-zk-auth"] = authentication.Presentation.ToBase64(),
            ["x-signal-zk-auth-signature"] = authentication.PresentationSignature.ToBase64(),
        };
        string directory = media ? "/v1/archives/media" : "/v1/archives";
        var ws = await SendAsync(HttpMethod.Get, string.Create(CultureInfo.InvariantCulture,
            $"{directory}/upload/form?uploadLength={size}"), headers: headers, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        if (ws.StatusCode is 401 or 403 or 413)
            throw new ChatResponseException(ws, ChatFailureKind.ServiceSpecific);
        return ParseUploadForm(ws);
    }

    private static ChatUploadForm ParseUploadForm(ChatResponse response)
    {
        using var json = ParseJson(response);
        var form = json.RootElement;
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in form.GetProperty("headers").EnumerateObject())
            headers[header.Name] = header.Value.GetString() ?? throw new InvalidDataException("Missing upload header value.");
        return new ChatUploadForm(form.GetProperty("cdn").GetUInt32(), form.GetProperty("key").GetString()
            ?? throw new InvalidDataException("Missing upload key."), new ReadOnlyDictionary<string, string>(headers),
            ParseUploadUri(form.GetProperty("signedUploadLocation").GetString()));
    }

    internal static ChatUploadForm ParseUploadForm(Common.UploadForm? response)
    {
        if (response is null)
            throw new InvalidDataException("Missing upload form in the gRPC response.");
        return new ChatUploadForm(response.Cdn, response.Key,
            new ReadOnlyDictionary<string, string>(new Dictionary<string, string>(response.Headers, StringComparer.OrdinalIgnoreCase)),
            ParseUploadUri(response.SignedUploadLocation));
    }

    private static Uri ParseUploadUri(string? address) => !string.IsNullOrWhiteSpace(address) &&
        Uri.TryCreate(address, UriKind.RelativeOrAbsolute, out var url) &&
        (!url.IsAbsoluteUri || url.Scheme is "https" or "http")
        ? url
        : throw new InvalidDataException("Expected an HTTP, HTTPS, or relative upload location.");
}
