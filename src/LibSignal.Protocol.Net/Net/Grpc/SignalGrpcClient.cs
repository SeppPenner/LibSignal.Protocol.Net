// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs and rust/net/infra/src/http_client.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Google.Protobuf.WellKnownTypes;
using Requirements = LibSignal.Net.Grpc.Require;

namespace LibSignal.Net;

/// <summary>A service error returned by a gRPC call.</summary>
public sealed class SignalGrpcException : IOException
{
    internal SignalGrpcException(int statusCode, ChatFailureKind kind, uint? retryAfter = null, string? reason = null,
        IReadOnlyList<Any>? details = null, string? description = null)
        : base(description ?? $"The Signal gRPC call returned status {statusCode}.")
    {
        StatusCode = statusCode;
        Kind = kind;
        RetryAfterSeconds = retryAfter;
        ServerReason = reason;
        Details = details ?? Array.Empty<Any>();
    }

    /// <summary>The reported gRPC status code or the status derived from an intermediary HTTP response.</summary>
    public int StatusCode { get; }

    /// <summary>The failure classification used by the Signal chat API.</summary>
    public ChatFailureKind Kind { get; }

    /// <summary>The server-supplied retry delay in seconds, when present.</summary>
    public uint? RetryAfterSeconds { get; }

    /// <summary>The reason in a Signal ErrorInfo detail, when present.</summary>
    public string? ServerReason { get; }

    internal IReadOnlyList<Any> Details { get; }
}

/// <summary>Executes Signal gRPC calls over a pinned HTTP/2 connection.</summary>
public sealed partial class SignalGrpcClient : IDisposable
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
        ArgumentNullException.ThrowIfNull(message);
        string path = GetPath(method, message.Descriptor, parser, clientStreaming: false, serverStreaming: false);
        return CallCoreAsync(path, message, parser, acceptGzip, cancellationToken, IsAnonymous(method));
    }

    /// <summary>Invokes a server-streaming gRPC method such as provisioning or backup media copy.</summary>
    public IAsyncEnumerable<T> CallServerStreamingAsync<T>(MethodDescriptor method, IMessage message, MessageParser<T> parser,
        bool acceptGzip = false, CancellationToken cancellationToken = default) where T : IMessage<T>
    {
        ArgumentNullException.ThrowIfNull(message);
        string path = GetPath(method, message.Descriptor, parser, clientStreaming: false, serverStreaming: true);
        return ReadMessagesAsync(path, _ => new ByteArrayContent(Encode(message)), parser, acceptGzip, IsAnonymous(method),
            options.StreamingRequestTimeout, cancellationToken);
    }

    /// <summary>Streams requests and responses concurrently for a bidirectional Signal gRPC method.</summary>
    public IAsyncEnumerable<TResponse> CallBidirectionalStreamingAsync<TRequest, TResponse>(MethodDescriptor method,
        IAsyncEnumerable<TRequest> requests, MessageParser<TRequest> requestParser, MessageParser<TResponse> responseParser,
        bool acceptGzip = false, CancellationToken cancellationToken = default)
        where TRequest : IMessage<TRequest> where TResponse : IMessage<TResponse>
    {
        ArgumentNullException.ThrowIfNull(requests);
        ArgumentNullException.ThrowIfNull(requestParser);
        string path = GetPath(method, requestParser.ParseFrom(Array.Empty<byte>()).Descriptor, responseParser,
            clientStreaming: true, serverStreaming: true);
        return ReadMessagesAsync(path, token => new StreamingContent<TRequest>(requests, token, options.MaxWebSocketMessageBytes),
            responseParser, acceptGzip, IsAnonymous(method), options.StreamingRequestTimeout, cancellationToken);
    }

    private static string GetPath<T>(MethodDescriptor method, MessageDescriptor inputType, MessageParser<T> parser,
        bool clientStreaming, bool serverStreaming)
        where T : IMessage<T>
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(parser);
        if (method.IsClientStreaming != clientStreaming || method.IsServerStreaming != serverStreaming)
            throw new ArgumentException("The call does not support this RPC streaming mode.", nameof(method));
        if (method.InputType.FullName != inputType.FullName ||
            method.OutputType.FullName != parser.ParseFrom(Array.Empty<byte>()).Descriptor.FullName)
            throw new ArgumentException("The protobuf types must match the gRPC method descriptor.", nameof(method));
        return $"/{method.Service.FullName}/{method.Name}";
    }

    private static bool IsAnonymous(MethodDescriptor method) =>
        method.Service.GetOptions()?.GetExtension(Requirements.RequireExtensions.Auth) == Requirements.Auth.OnlyAnonymous;

    internal async Task<T> CallCoreAsync<T>(string path, IMessage message, MessageParser<T> parser, bool acceptGzip,
        CancellationToken cancellationToken, bool anonymous = false) where T : IMessage<T>
    {
        await using var messages = ReadMessagesAsync(path, _ => new ByteArrayContent(Encode(message)), parser, acceptGzip, anonymous, options.RequestTimeout,
            cancellationToken).GetAsyncEnumerator();
        if (!await messages.MoveNextAsync().ConfigureAwait(false))
            throw new InvalidDataException("Missing gRPC response message.");
        T response = messages.Current;
        if (await messages.MoveNextAsync().ConfigureAwait(false))
            throw new InvalidDataException("Unexpected extra message in a unary gRPC response.");
        return response;
    }

    private async IAsyncEnumerable<T> ReadMessagesAsync<T>(string path, Func<CancellationToken, HttpContent> makeContent,
        MessageParser<T> parser, bool acceptGzip, bool anonymous, TimeSpan requestTimeout,
        [EnumeratorCancellation] CancellationToken cancellationToken) where T : IMessage<T>
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        using var deadline = new CancellationTokenSource(requestTimeout, options.TimeProvider);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        using HttpRequestMessage request = CreateRequest(path, makeContent(timeout.Token), acceptGzip, anonymous);
        try
        {
            using HttpResponseMessage response = await WithTimeoutAsync(
                () => transport.SendAsync(request, timeout.Token), cancellationToken).ConfigureAwait(false);
            if ((!response.IsSuccessStatusCode || response.Headers.Contains("grpc-status")) &&
                SignalGrpcStatus.GetError(response) is { } initialError)
                throw initialError;
            if (response.Content.Headers.ContentType?.MediaType is not ("application/grpc" or "application/grpc+proto"))
                throw new InvalidDataException("Invalid gRPC response content type.");

            await using Stream stream = await WithTimeoutAsync(() => response.Content.ReadAsStreamAsync(timeout.Token),
                cancellationToken).ConfigureAwait(false);
            byte[] frame = new byte[5];
            while (true)
            {
                byte[]? payload = await WithTimeoutAsync(() => ReadFrameAsync(stream, frame, timeout.Token), cancellationToken)
                    .ConfigureAwait(false);
                if (payload is null)
                    break;
                yield return parser.ParseFrom(Decode(frame[0], payload, acceptGzip, response.Headers, options.MaxWebSocketMessageBytes));
            }
            if (SignalGrpcStatus.GetError(response) is { } finalError)
                throw finalError;
        }
        finally
        {
            await timeout.CancelAsync().ConfigureAwait(false);
        }
    }

    private HttpRequestMessage CreateRequest(string path, HttpContent content, bool acceptGzip, bool anonymous)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri(address, path))
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = content,
        };
        try
        {
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            request.Headers.TE.ParseAdd("trailers");
            foreach ((string name, string value) in headers)
                if (!name.Equals("x-signal-receive-stories", StringComparison.OrdinalIgnoreCase) &&
                    (!anonymous || !name.Equals("authorization", StringComparison.OrdinalIgnoreCase)))
                    request.Headers.Add(name, value);
            if (acceptGzip)
                request.Headers.Add("grpc-accept-encoding", "gzip");
            return request;
        }
        catch
        {
            request.Dispose();
            throw;
        }
    }

    private async Task<byte[]?> ReadFrameAsync(Stream stream, byte[] header, CancellationToken token)
    {
        int prefix = await stream.ReadAtLeastAsync(header, header.Length, false, token).ConfigureAwait(false);
        if (prefix == 0)
            return null;
        if (prefix != 5)
            throw new InvalidDataException("Truncated gRPC frame header.");
        uint length = BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(1));
        if (length > options.MaxWebSocketMessageBytes)
            throw new InvalidDataException("The gRPC frame exceeds the configured message limit.");
        byte[] payload = new byte[length];
        await stream.ReadExactlyAsync(payload, token).ConfigureAwait(false);
        return payload;
    }

    private static async Task<T> WithTimeoutAsync<T>(Func<Task<T>> read, CancellationToken cancellationToken)
    {
        try
        {
            return await read().ConfigureAwait(false);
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

    private sealed class StreamingContent<T>(IAsyncEnumerable<T> requests, CancellationToken callToken, int limit)
        : HttpContent where T : IMessage<T>
    {
        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken token)
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(callToken, token);
            await stream.FlushAsync(stop.Token).ConfigureAwait(false);
            await foreach (T request in requests.WithCancellation(stop.Token).ConfigureAwait(false))
            {
                byte[] encoded = Encode(request);
                if (encoded.Length - 5 > limit)
                    throw new InvalidDataException("The gRPC request frame exceeds the configured message limit.");
                await stream.WriteAsync(encoded, stop.Token).ConfigureAwait(false);
                await stream.FlushAsync(stop.Token).ConfigureAwait(false);
            }
        }
    }

    private static byte[] Decode(byte compressed, byte[] payload, bool acceptGzip, HttpResponseHeaders headers, int limit)
    {
        if (compressed == 0)
            return payload;
        if (compressed != 1 || !headers.TryGetValues("grpc-encoding", out var values) || values.SingleOrDefault() != "gzip")
            throw new InvalidDataException("Unexpected compression in a gRPC response.");
        if (!acceptGzip)
            throw new SignalGrpcException(12, ChatFailureKind.Transport,
                description: "Unimplemented gRPC response compression. The client did not advertise gzip.");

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
