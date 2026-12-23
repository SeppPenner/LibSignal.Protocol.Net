// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs and rust/net/infra/src/http_client.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.Reflection;

namespace LibSignal.Net;

/// <summary>A service error returned by a gRPC call.</summary>
public sealed class SignalGrpcException : IOException
{
    internal SignalGrpcException(int statusCode) : base($"The Signal gRPC call returned status {statusCode}.")
        => StatusCode = statusCode;

    /// <summary>The gRPC status code returned by the peer.</summary>
    public int StatusCode { get; }
}

/// <summary>Executes unary Signal gRPC calls over a pinned HTTP/2 connection.</summary>
public sealed class SignalGrpcClient : IDisposable
{
    private readonly Uri address;
    private readonly HttpMessageInvoker transport;
    private readonly IReadOnlyDictionary<string, string> headers;
    private readonly SignalNetworkOptions options;
    private readonly bool ownsTransport;
    private bool disposed;

    internal SignalGrpcClient(Uri address, HttpMessageInvoker transport, IReadOnlyDictionary<string, string> headers,
        SignalNetworkOptions options, bool ownsTransport)
    {
        this.address = address;
        this.transport = transport;
        this.headers = headers;
        this.options = options;
        this.ownsTransport = ownsTransport;
    }

    /// <summary>Invokes a unary gRPC method from the bundled Signal service descriptors.</summary>
    public Task<T> CallAsync<T>(MethodDescriptor method, IMessage message, MessageParser<T> parser,
        bool acceptGzip = false, CancellationToken cancellationToken = default) where T : IMessage<T>
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(parser);
        if (method.IsClientStreaming || method.IsServerStreaming)
            throw new ArgumentException("Expected a unary RPC method.", nameof(method));
        if (method.InputType.FullName != message.Descriptor.FullName ||
            method.OutputType.FullName != parser.ParseFrom(Array.Empty<byte>()).Descriptor.FullName)
            throw new ArgumentException("The protobuf types must match the gRPC method descriptor.", nameof(method));

        return CallCoreAsync($"/{method.Service.FullName}/{method.Name}", message, parser, acceptGzip, cancellationToken);
    }

    internal async Task<T> CallCoreAsync<T>(string path, IMessage message, MessageParser<T> parser, bool acceptGzip,
        CancellationToken cancellationToken) where T : IMessage<T>
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(options.RequestTimeout);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(address, path))
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new ByteArrayContent(Encode(message)),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            request.Headers.TE.ParseAdd("trailers");
            foreach ((string name, string value) in headers)
                if (!name.Equals("x-signal-receive-stories", StringComparison.OrdinalIgnoreCase))
                    request.Headers.Add(name, value);
            if (acceptGzip)
                request.Headers.Add("grpc-accept-encoding", "gzip");

            using HttpResponseMessage response = await transport.SendAsync(request, timeout.Token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentType?.MediaType is not ("application/grpc" or "application/grpc+proto"))
                throw new InvalidDataException("Invalid gRPC response content type.");

            await using Stream stream = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            byte[] frame = new byte[5];
            int prefix = await stream.ReadAtLeastAsync(frame, frame.Length, false, timeout.Token).ConfigureAwait(false);
            if (prefix == 0)
            {
                CheckStatus(response);
                throw new InvalidDataException("Missing gRPC response message.");
            }
            if (prefix != 5)
                throw new InvalidDataException("Truncated gRPC frame header.");
            byte compressed = frame[0];
            uint length = BinaryPrimitives.ReadUInt32BigEndian(frame.AsSpan(1));
            if (length > options.MaxWebSocketMessageBytes)
                throw new InvalidDataException("The gRPC frame exceeds the configured message limit.");
            byte[] payload = new byte[length];
            await stream.ReadExactlyAsync(payload, timeout.Token).ConfigureAwait(false);
            if (await stream.ReadAsync(frame.AsMemory(0, 1), timeout.Token).ConfigureAwait(false) != 0)
                throw new InvalidDataException("Unexpected extra message in a unary gRPC response.");
            CheckStatus(response);
            return parser.ParseFrom(Decode(compressed, payload, acceptGzip, response.Headers, options.MaxWebSocketMessageBytes));
        }
        catch (OperationCanceledException error) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("The gRPC request timed out.", error);
        }
    }

    private static byte[] Encode(IMessage message)
    {
        byte[] payload = message.ToByteArray();
        byte[] frame = new byte[checked(5 + payload.Length)];
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(1), (uint)payload.Length);
        payload.CopyTo(frame, 5);
        return frame;
    }

    private static byte[] Decode(byte compressed, byte[] payload, bool acceptGzip, HttpResponseHeaders headers, int limit)
    {
        if (compressed == 0)
            return payload;
        if (compressed != 1 || !acceptGzip || !headers.TryGetValues("grpc-encoding", out var values) ||
            values.SingleOrDefault() != "gzip")
            throw new InvalidDataException("Unexpected compression in a gRPC response.");

        using var gzip = new GZipStream(new MemoryStream(payload), CompressionMode.Decompress);
        using var decompressed = new MemoryStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = gzip.Read(buffer)) != 0)
        {
            if (decompressed.Length + read > limit)
                throw new InvalidDataException("The decompressed gRPC message exceeds the configured limit.");
            decompressed.Write(buffer, 0, read);
        }
        return decompressed.ToArray();
    }

    private static void CheckStatus(HttpResponseMessage response)
    {
        if (!response.TrailingHeaders.TryGetValues("grpc-status", out var values) &&
            !response.Headers.TryGetValues("grpc-status", out values))
            throw new InvalidDataException("Missing gRPC status.");
        string[] statuses = values.ToArray();
        if (statuses.Length != 1 || !int.TryParse(statuses[0], NumberStyles.None, CultureInfo.InvariantCulture, out int status))
            throw new InvalidDataException("Invalid gRPC status.");
        if (status != 0)
            throw new SignalGrpcException(status);
    }

    /// <summary>Releases the HTTP transport if this client owns it.</summary>
    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        if (ownsTransport)
            transport.Dispose();
    }
}
