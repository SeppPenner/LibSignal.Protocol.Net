// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/api/CdnApi.kt,
// lib/network/src/main/java/org/signal/network/rest/SignalRestClient.kt and
// lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/http/DigestingUploadStream.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Service.Proto.Groups;

namespace LibSignal.Service;

/// <summary>Creates and resumes uploads on the configured Signal CDNs.</summary>
public sealed class CdnUploads(PushServiceSocket socket)
{
    private const string Tus = "Tus-Resumable";
    private const string TusVersion = "1.0.0";
    private const string Offset = "Upload-Offset";
    private const string Length = "Upload-Length";
    private const string OctetStream = "application/octet-stream";
    private const string OffsetStream = "application/offset+octet-stream";

    /// <summary>Gets the deterministic resume location for a CDN 3 creation-with-upload request.</summary>
    public static Uri GetTusResumeLocation(ChatUploadForm form)
    {
        if (form.Cdn != 3)
            throw new ArgumentException("Expected a CDN 3 upload form.", nameof(form));
        if (!form.UploadLocation.IsAbsoluteUri)
        {
            string location = form.UploadLocation.OriginalString;
            int suffixStart = location.AsSpan().IndexOfAny('?', '#');
            string path = suffixStart < 0 ? location : location[..suffixStart];
            string suffix = suffixStart < 0 ? "" : location[suffixStart..];
            return new Uri(path.TrimEnd('/') + "/" + Uri.EscapeDataString(form.Key) + suffix, UriKind.Relative);
        }
        var uri = new UriBuilder(form.UploadLocation)
        {
            Path = form.UploadLocation.AbsolutePath.TrimEnd('/') + "/" + Uri.EscapeDataString(form.Key)
        };
        return uri.Uri;
    }

    /// <summary>Creates a CDN 3 upload and writes its first chunk in the same request.</summary>
    public async Task<long> CreateWithDataAsync(ChatUploadForm form, Stream ciphertext, long count, long length,
        string? checksumSha256 = null, CancellationToken cancellationToken = default)
    {
        if (form.Cdn != 3)
            throw new ArgumentException("Expected a CDN 3 upload form.", nameof(form));
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ArgumentOutOfRangeException.ThrowIfLessThan(length, count);
        using var body = new UploadChunk(ciphertext, count, OffsetStream);
        using var request = CreateRequest(form.Cdn, HttpMethod.Post, form.UploadLocation, form.Headers, body);
        request.Headers.Add(Tus, TusVersion);
        request.Headers.Add(Length, length.ToString(CultureInfo.InvariantCulture));
        if (checksumSha256 is not null)
            request.Headers.Add("x-signal-checksum-sha256", checksumSha256);

        using var response = await SendAsync(form.Cdn, request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
        return ReadTusOffset(response, 0, count, count);
    }

    /// <summary>Posts an already encrypted avatar using a CDN 0 multipart form.</summary>
    public async Task<string> UploadAvatarAsync(AvatarUploadAttributes form, ReadOnlyMemory<byte> ciphertext,
        string contentType = OctetStream, CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/");
        var multipart = new MultipartFormDataContent();
        request.Content = multipart;
        multipart.Add(new StringContent(form.Acl), "acl");
        multipart.Add(new StringContent(form.Key), "key");
        multipart.Add(new StringContent(form.Policy), "policy");
        multipart.Add(new StringContent(contentType), "Content-Type");
        multipart.Add(new StringContent(form.Algorithm), "x-amz-algorithm");
        multipart.Add(new StringContent(form.Credential), "x-amz-credential");
        multipart.Add(new StringContent(form.Date), "x-amz-date");
        multipart.Add(new StringContent(form.Signature), "x-amz-signature");
        var file = new ReadOnlyMemoryContent(ciphertext);
        file.Headers.ContentType = new(contentType);
        multipart.Add(file, "file", "file");
        using var response = await SendAsync(0, request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
        return form.Key;
    }

    /// <summary>Creates a CDN 2 or CDN 3 resumable upload and returns its resume location.</summary>
    public async Task<Uri> CreateAsync(ChatUploadForm form, string? checksumSha256 = null,
        CancellationToken cancellationToken = default)
    {
        ValidateResumableCdn(form.Cdn);
        using var request = CreateRequest(form.Cdn, HttpMethod.Post, form.UploadLocation, form.Headers, new ByteArrayContent([]));
        if (form.Cdn == 2)
            request.Content!.Headers.ContentType = new(OctetStream);
        else
        {
            request.Headers.Add(Tus, TusVersion);
            request.Headers.Add("Upload-Defer-Length", "1");
            if (checksumSha256 is not null)
                request.Headers.Add("x-signal-checksum-sha256", checksumSha256);
        }

        using var response = await SendAsync(form.Cdn, request, cancellationToken).ConfigureAwait(false);
        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
        Uri location = response.Headers.Location ??
            throw new MalformedServiceResponseException("The CDN response is missing its upload location.");
        return location.IsAbsoluteUri ? location : new Uri(ResolveLocation(form.Cdn, form.UploadLocation), location);
    }

    /// <summary>Returns the number of ciphertext bytes already accepted by the CDN.</summary>
    public async Task<long> GetOffsetAsync(uint cdn, Uri location, long length,
        IReadOnlyDictionary<string, string>? headers = null, CancellationToken cancellationToken = default)
    {
        ValidateResumableCdn(cdn);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        using var request = cdn == 2
            ? CreateRequest(cdn, HttpMethod.Put, location, null, new ByteArrayContent([]))
            : CreateRequest(cdn, HttpMethod.Head, location, headers, null);
        if (cdn == 2)
            request.Content!.Headers.ContentRange = new ContentRangeHeaderValue(length);
        else
            request.Headers.Add(Tus, TusVersion);

        using var response = await SendAsync(cdn, request, cancellationToken).ConfigureAwait(false);
        if (cdn != 2 || (int)response.StatusCode != 308)
        {
            if (!response.IsSuccessStatusCode)
                throw CdnUploadException.ForOffset(await PushServiceSocket.SnapshotAsync(response, cancellationToken).ConfigureAwait(false), cdn);
            if (cdn == 2)
                return length;
        }

        try
        {
            return cdn == 2 ? ReadCdn2Range(response, length) : ReadTusOffset(response, 0, length, null);
        }
        catch (MalformedServiceResponseException)
        {
            throw CdnUploadException.InvalidLocation(await PushServiceSocket.SnapshotAsync(response, cancellationToken).ConfigureAwait(false));
        }
    }

    /// <summary>Sends the next portion of ciphertext from the stream's current position and returns the persisted offset.</summary>
    public async Task<long> WriteAsync(uint cdn, Uri location, Stream ciphertext, long offset, long count, long length,
        IReadOnlyDictionary<string, string>? headers = null, CancellationToken cancellationToken = default)
    {
        ValidateResumableCdn(cdn);
        ArgumentNullException.ThrowIfNull(ciphertext);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ArgumentOutOfRangeException.ThrowIfLessThan(length, offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, length - offset);

        using var content = new UploadChunk(ciphertext, count, cdn == 2 ? OctetStream : OffsetStream, offset);
        using var request = CreateRequest(cdn, cdn == 2 ? HttpMethod.Put : HttpMethod.Patch, location,
            cdn == 2 ? null : headers, content);
        if (cdn == 2)
            content.Headers.ContentRange = new ContentRangeHeaderValue(offset, offset + count - 1, length);
        else
        {
            request.Headers.Add(Tus, TusVersion);
            request.Headers.Add(Offset, offset.ToString(CultureInfo.InvariantCulture));
            request.Headers.Add(Length, length.ToString(CultureInfo.InvariantCulture));
        }

        using var response = await SendAsync(cdn, request, cancellationToken).ConfigureAwait(false);
        long end = offset + count;
        if (cdn == 2 && (int)response.StatusCode == 308)
        {
            long persisted = ReadCdn2Range(response, length);
            if (persisted < offset || persisted > end)
                throw InvalidOffset();
            return persisted;
        }

        await EnsureSuccessAsync(response, cancellationToken).ConfigureAwait(false);
        if (cdn == 2 && end != length)
            throw InvalidOffset();
        return cdn == 2 ? length : ReadTusOffset(response, offset, end, end);
    }

    private static void ValidateResumableCdn(uint cdn)
    {
        if (cdn is not (2 or 3))
            throw new ArgumentOutOfRangeException(nameof(cdn));
    }

    private Task<HttpResponseMessage> SendAsync(uint cdn, HttpRequestMessage request, CancellationToken token) =>
        PushServiceSocket.SendAsync(socket.GetCdn(cdn), request, HttpCompletionOption.ResponseHeadersRead, token);

    internal Uri ResolveLocation(uint cdn, Uri location) => location.IsAbsoluteUri ? location
        : new Uri(new Uri(socket.GetCdn(cdn).BaseAddress!.GetLeftPart(UriPartial.Authority)), location);

    private HttpRequestMessage CreateRequest(uint cdn, HttpMethod method, Uri location, IReadOnlyDictionary<string, string>? headers,
        HttpContent? body)
    {
        Uri absoluteLocation = ResolveLocation(cdn, location);
        if (absoluteLocation.Scheme is not ("https" or "http"))
            throw new ArgumentException("Expected an HTTP, HTTPS, or relative upload location.", nameof(location));

        // Use the configured CDN authority and trust policy for signed upload URLs and resumed requests.
        var request = new HttpRequestMessage(method, absoluteLocation.PathAndQuery) { Content = body };
        try
        {
            if (headers is not null)
            {
                foreach ((string name, string value) in headers)
                {
                    if (name.Equals("Host", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals(Tus, StringComparison.OrdinalIgnoreCase) ||
                        name.Equals(Offset, StringComparison.OrdinalIgnoreCase) ||
                        name.Equals(Length, StringComparison.OrdinalIgnoreCase))
                        continue;
                    request.Headers.Add(name, value);
                }
            }

            return request;
        }
        catch
        {
            request.Dispose();
            throw;
        }
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage response, CancellationToken token)
    {
        if (!response.IsSuccessStatusCode)
            throw CdnUploadException.Create(await PushServiceSocket.SnapshotAsync(response, token).ConfigureAwait(false));
    }

    private static long ReadCdn2Range(HttpResponseMessage response, long length)
    {
        string? value = ReadHeader(response, "Range");
        if (value is null)
            return 0;
        const string prefix = "bytes=0-";
        return value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            long.TryParse(value.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out long end) && end < length
            ? end + 1 : throw InvalidOffset();
    }

    private static long ReadTusOffset(HttpResponseMessage response, long minimum, long maximum, long? fallback)
    {
        string? value = ReadHeader(response, Offset);
        if (value is null && fallback is long expected)
            return expected;
        return long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long offset) &&
            offset >= minimum && offset <= maximum ? offset : throw InvalidOffset();
    }

    private static string? ReadHeader(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? string.Join(",", values) : null;

    private static MalformedServiceResponseException InvalidOffset() => new("The CDN returned an invalid upload offset.");

    internal sealed class UploadChunk : HttpContent
    {
        private readonly Stream input;
        private readonly long length;
        private readonly long offset;
        private int started;

        internal UploadChunk(Stream input, long length, string mediaType, long offset = 0)
        {
            this.input = input;
            this.length = length;
            this.offset = offset;
            Headers.ContentType = new(mediaType);
        }

        protected override bool TryComputeLength(out long computed)
        {
            computed = length;
            return true;
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            if (Interlocked.Exchange(ref started, 1) != 0)
                throw new InvalidOperationException("The upload chunk has already been consumed.");
            if (input is DigestingUploadStream router && router.Position != offset)
                throw new InvalidOperationException("Attachment upload chunks must be sent in order.");
            byte[] buffer = new byte[32768];
            for (long remaining = length; remaining > 0;)
            {
                int count = (int)Math.Min(buffer.Length, remaining);
                await input.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                await stream.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                remaining -= count;
            }
        }
    }
}
