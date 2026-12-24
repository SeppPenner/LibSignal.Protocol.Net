// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/PushServiceSocket.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Service.Messages;

namespace LibSignal.Service;

/// <summary>Sends requests to the Signal REST, storage service, and CDN authorities.</summary>
/// <remarks>The caller owns the supplied clients and configures their TLS trust and redirect behavior.</remarks>
public sealed class PushServiceSocket
{
    private readonly HttpClient service;
    private readonly HttpClient storage;
    private readonly Dictionary<uint, HttpClient> cdns;
    private readonly Func<SignalCredentials?>? credentials;
    private readonly string? signalAgent;

    /// <summary>Configures HTTPS clients with separate authorities and optional account credentials.</summary>
    public PushServiceSocket(HttpClient service, HttpClient storage, IReadOnlyDictionary<uint, HttpClient> cdns,
        Func<SignalCredentials?>? credentials = null, string? signalAgent = null)
    {
        ValidateClient(service);
        ValidateClient(storage);
        ArgumentNullException.ThrowIfNull(cdns);
        foreach (HttpClient cdn in cdns.Values)
            ValidateClient(cdn);
        this.service = service;
        this.storage = storage;
        this.cdns = new(cdns);
        this.credentials = credentials;
        this.signalAgent = signalAgent;
    }

    /// <summary>Sends a service request with device credentials, explicit authorization, or sealed sender authorization.</summary>
    public async Task<ChatResponse> RequestAsync(HttpMethod method, string path, HttpContent? body = null,
        IReadOnlyDictionary<string, string>? headers = null, SealedSendAuthorization? sealedSender = null,
        bool authenticate = true, CancellationToken cancellationToken = default)
    {
        using var request = CreateRequest(method, path, body, headers);
        if (!request.Headers.Contains("Authorization") && authenticate)
        {
            if (sealedSender is { Header: { } header, Value: { } value })
                request.Headers.Add(header, value);
            else if (sealedSender is null && credentials?.Invoke() is { } current)
                request.Headers.Add("Authorization", current.Authorization);
        }
        if (signalAgent is not null)
            request.Headers.Add("X-Signal-Agent", signalAgent);
        return await ReadResponseAsync(service, request, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<ChatResponse> RequestStorageAsync(HttpMethod method, string path, string? authorization,
        IMessage? body, IReadOnlyDictionary<string, string>? headers, CancellationToken token)
    {
        HttpContent? content = body is null ? null : new ByteArrayContent(body.ToByteArray());
        if (content is not null)
            content.Headers.ContentType = new("application/x-protobuf");
        using var request = CreateRequest(method, path, content, headers);
        if (authorization is not null)
            request.Headers.Add("Authorization", authorization);
        return await ReadResponseAsync(storage, request, token).ConfigureAwait(false);
    }

    internal static HttpContent JsonContent(object value)
    {
        var content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(value, ServiceResponseMapper.JsonOptions));
        content.Headers.ContentType = new("application/json");
        return content;
    }

    /// <summary>Downloads an attachment or archived media object using the path for its remote identifier type.</summary>
    public Task DownloadAttachmentAsync(uint cdn, SignalServiceAttachmentRemoteId remoteId, Stream destination,
        long maximumSize, long offset = 0, IReadOnlyDictionary<string, string>? headers = null,
        IProgress<long>? progress = null, CancellationToken cancellationToken = default)
    {
        string path = remoteId switch
        {
            SignalServiceAttachmentRemoteId.V2 item => FormattableString.Invariant($"attachments/{item.CdnId}"),
            SignalServiceAttachmentRemoteId.V4 item => "attachments/" + Uri.EscapeDataString(item.CdnKey),
            SignalServiceAttachmentRemoteId.Backup item => "backups/" + item.MediaCdnPath.Trim('/') + "/" +
                Uri.EscapeDataString(item.MediaId),
            _ => throw new ArgumentException("Unsupported CDN object identifier.", nameof(remoteId))
        };
        return DownloadAsync(cdn, path, destination, maximumSize, offset, headers, progress, cancellationToken);
    }

    /// <summary>Downloads an encrypted sticker from CDN 0.</summary>
    public Task<byte[]> DownloadStickerAsync(ReadOnlyMemory<byte> packId, uint stickerId,
        CancellationToken cancellationToken = default) =>
        DownloadStickerResourceAsync(FormattableString.Invariant($"stickers/{Convert.ToHexStringLower(packId.Span)}/full/{stickerId}"),
            cancellationToken);

    /// <summary>Downloads an encrypted sticker manifest from CDN 0.</summary>
    public Task<byte[]> DownloadStickerManifestAsync(ReadOnlyMemory<byte> packId, CancellationToken cancellationToken = default) =>
        DownloadStickerResourceAsync($"stickers/{Convert.ToHexStringLower(packId.Span)}/manifest.proto", cancellationToken);

    private async Task<byte[]> DownloadStickerResourceAsync(string path, CancellationToken token)
    {
        using var output = new MemoryStream();
        await DownloadAsync(0, path, output, 1024 * 1024, cancellationToken: token).ConfigureAwait(false);
        return output.ToArray();
    }

    /// <summary>Downloads an object from the selected CDN, optionally continuing a partial download.</summary>
    /// <param name="cdn">The CDN number from the service metadata.</param>
    /// <param name="path">The relative CDN object path with escaped path segments.</param>
    /// <param name="destination">The stream positioned at the first byte to write.</param>
    /// <param name="maximumSize">The maximum total size, including a previously downloaded prefix.</param>
    /// <param name="offset">The length of the existing prefix.</param>
    /// <param name="headers">Optional CDN credentials and object headers.</param>
    /// <param name="progress">Receives the total bytes downloaded so far.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    public async Task DownloadAsync(uint cdn, string path, Stream destination, long maximumSize, long offset = 0,
        IReadOnlyDictionary<string, string>? headers = null, IProgress<long>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumSize, offset);
        using var request = CreateRequest(HttpMethod.Get, '/' + path.TrimStart('/'), null, headers);
        if (offset > 0)
            request.Headers.Range = new RangeHeaderValue(offset, null);
        using HttpResponseMessage response = await SendAsync(GetCdn(cdn), request, HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new ServiceStatusException(await SnapshotAsync(response, cancellationToken).ConfigureAwait(false));

        long? length = response.Content.Headers.ContentLength;
        if (offset > 0)
        {
            ContentRangeHeaderValue? range = response.Content.Headers.ContentRange;
            if (response.StatusCode != HttpStatusCode.PartialContent || range is null ||
                range.Unit != "bytes" || range.From != offset || range.To is not long end || end < offset ||
                range.Length is long total && (end >= total || total > maximumSize) ||
                length is not null && end - offset != length - 1)
                throw new MalformedServiceResponseException("The CDN did not return the requested byte range.");
            length ??= checked(end - offset + 1);
        }

        if (length > maximumSize - offset)
            throw new IOException("The CDN response exceeds the download size limit.");

        await using Stream input = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        byte[] buffer = new byte[32768];
        long received = 0;
        int read;
        while ((read = await input.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (read > (length ?? (maximumSize - offset)) - received)
                throw new IOException("The CDN response exceeds the expected download size.");
            await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            received += read;
            progress?.Report(offset + received);
        }

        if (length is not null && received != length)
            throw new EndOfStreamException("The CDN response ended before the expected download size.");
    }

    /// <summary>Reads the modification date reported by the selected CDN.</summary>
    public async Task<DateTimeOffset> GetLastModifiedAsync(uint cdn, string path,
        IReadOnlyDictionary<string, string>? headers = null, CancellationToken cancellationToken = default)
    {
        using var request = CreateRequest(HttpMethod.Head, '/' + path.TrimStart('/'), null, headers);
        using HttpResponseMessage response = await SendAsync(GetCdn(cdn), request, HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new ServiceStatusException(await SnapshotAsync(response, cancellationToken).ConfigureAwait(false));
        return response.Content.Headers.LastModified ??
            throw new MalformedServiceResponseException("The CDN did not return a valid Last-Modified header.");
    }

    internal static string Base64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static string QueryBoolean(bool value) => value ? "true" : "false";

    internal static async Task<ServiceStatusException> StatusErrorAsync(HttpResponseMessage response, CancellationToken token) =>
        new(await SnapshotAsync(response, token).ConfigureAwait(false));

    internal HttpClient GetCdn(uint number) => cdns.TryGetValue(number, out var cdn) ? cdn
        : throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"CDN {number} is not configured."));

    private static void ValidateClient(HttpClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (client.BaseAddress is not { IsAbsoluteUri: true, Scheme: "https", UserInfo.Length: 0 })
            throw new ArgumentException("Expected a client with an HTTPS base address.", nameof(client));
    }

    private static HttpRequestMessage CreateRequest(HttpMethod method, string path, HttpContent? content,
        IReadOnlyDictionary<string, string>? headers)
    {
        if (!path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal) ||
            path.Any(character => character <= ' ' || character >= 127 || character is '#' or '\\'))
            throw new ArgumentException("Expected an escaped service path and optional query.", nameof(path));

        var request = new HttpRequestMessage(method, path) { Content = content };
        try
        {
            if (headers is not null)
            {
                foreach ((string name, string value) in headers)
                    request.Headers.Add(name, value);
            }
            return request;
        }
        catch
        {
            request.Dispose();
            throw;
        }
    }

    private static async Task<ChatResponse> ReadResponseAsync(HttpClient client, HttpRequestMessage request, CancellationToken token)
    {
        using HttpResponseMessage response = await SendAsync(client, request, HttpCompletionOption.ResponseContentRead, token)
            .ConfigureAwait(false);
        return await SnapshotAsync(response, token).ConfigureAwait(false);
    }

    internal static Task<HttpResponseMessage> SendAsync(HttpClient client, HttpRequestMessage request,
        HttpCompletionOption completion, CancellationToken token)
    {
        request.Version = client.DefaultRequestVersion;
        request.VersionPolicy = client.DefaultVersionPolicy;
        Uri authority = client.BaseAddress!;
        request.RequestUri = new Uri(
            authority.GetLeftPart(UriPartial.Path).TrimEnd('/') + request.RequestUri!.OriginalString, UriKind.Absolute);
        return client.SendAsync(request, completion, token);
    }

    private static async Task<ChatResponse> SnapshotAsync(HttpResponseMessage response, CancellationToken token)
    {
        string[] headers = response.Headers.Concat(response.Content.Headers)
            .SelectMany(pair => pair.Value.Select(value => $"{pair.Key}: {value}")).ToArray();
        byte[] body = await response.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false);
        return new((int)response.StatusCode, response.ReasonPhrase, headers, body);
    }
}
