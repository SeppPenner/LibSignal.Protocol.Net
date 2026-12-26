// SPDX-License-Identifier: AGPL-3.0-only

using System.Globalization;
using System.Security.Cryptography;
using Google.Protobuf;
using Microsoft.AspNetCore.Http;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    private readonly Dictionary<string, CdnObject> attachments = [];
    private readonly Dictionary<string, byte[]> avatars = [];

    /// <summary>Returns the digest of a completed attachment as stored by the CDN.</summary>
    public byte[] GetAttachmentDigest(string key)
    {
        lock (gate)
            return SHA256.HashData(attachments[key].Bytes);
    }

    private Reply CreateAttachmentForm(string query)
    {
        if (!int.TryParse(Query(query, "uploadLength"), out int length) || length is <= 0 or > 20_000_000)
            return new(413);
        string key = Guid.NewGuid().ToString("N");
        string authorization = "Bearer " + Guid.NewGuid().ToString("N");
        attachments[key] = new(length, authorization);
        return Json(new
        {
            cdn = 3,
            key,
            headers = new Dictionary<string, string> { ["Authorization"] = authorization },
            signedUploadLocation = "/upload/" + key
        });
    }

    private async Task CdnAsync(HttpContext context)
    {
        if (context.Request.Method == "POST" && context.Request.Path == "/")
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            var file = form.Files.GetFile("file");
            string avatar = form["key"].ToString();
            if (file is null || avatar.Length == 0)
            {
                context.Response.StatusCode = 400;
                return;
            }
            using var buffer = new MemoryStream();
            await file.CopyToAsync(buffer, context.RequestAborted);
            lock (gate)
                avatars[avatar] = buffer.ToArray();
            context.Response.StatusCode = 204;
            return;
        }

        string[] path = context.Request.Path.ToString().Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (path.Length >= 2 && path[0] == "upload")
        {
            using var buffer = new MemoryStream();
            await context.Request.Body.CopyToAsync(buffer, context.RequestAborted);
            lock (gate)
                WriteAttachment(context, path[1], buffer.ToArray());
            return;
        }

        byte[]? bytes;
        lock (gate)
        {
            bytes = path switch
            {
                ["attachments", string key] when attachments.TryGetValue(key, out var item) &&
                    item.Bytes.Length == item.Length => item.Bytes,
                ["avatars", string key] => avatars.GetValueOrDefault("avatars/" + key),
                _ => null
            };
        }
        if (bytes is null)
        {
            context.Response.StatusCode = 404;
            return;
        }

        await Results.File(bytes, "application/octet-stream", enableRangeProcessing: true).ExecuteAsync(context);
    }

    private void WriteAttachment(HttpContext context, string key, byte[] body)
    {
        if (!attachments.TryGetValue(key, out var item) || context.Request.Headers.Authorization != item.Authorization)
        {
            context.Response.StatusCode = 401;
            return;
        }
        if (context.Request.Headers["Tus-Resumable"] != "1.0.0")
        {
            context.Response.StatusCode = 412;
            return;
        }
        context.Response.Headers["Tus-Resumable"] = "1.0.0";
        switch (context.Request.Method)
        {
            case "POST" when item.Bytes.Length == 0 &&
                int.TryParse(context.Request.Headers["Upload-Length"], out int length) && length == item.Length &&
                body.Length <= length:
                item.Bytes = body;
                context.Response.StatusCode = 201;
                context.Response.Headers.Location = "/upload/" + key + "/" + key;
                break;
            case "PATCH" when int.TryParse(context.Request.Headers["Upload-Offset"], out int offset) &&
                item.Bytes.Length == offset && body.Length <= item.Length - offset:
                item.Bytes = [.. item.Bytes, .. body];
                context.Response.StatusCode = 204;
                break;
            case "HEAD":
                context.Response.StatusCode = 200;
                context.Response.Headers["Upload-Length"] = item.Length.ToString(CultureInfo.InvariantCulture);
                break;
            default:
                context.Response.StatusCode = 409;
                return;
        }
        context.Response.Headers["Upload-Offset"] = item.Bytes.Length.ToString(CultureInfo.InvariantCulture);
    }

    private sealed class CdnObject(int length, string authorization)
    {
        internal int Length { get; } = length;
        internal string Authorization { get; } = authorization;
        internal byte[] Bytes { get; set; } = [];
    }
}
