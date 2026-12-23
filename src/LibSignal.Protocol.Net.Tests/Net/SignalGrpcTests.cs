// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs and rust/net/chat/src/grpc/keys.rs request/response tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Grpc.KeyTransparencyService;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using KeysRpc = LibSignal.Net.Grpc.Keys;
using MessagesRpc = LibSignal.Net.Grpc.Messages;
using ProvisioningRpc = LibSignal.Net.Grpc.Provisioning;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the HTTP/2 gRPC request mapping and trailer handling with a fake HTTP handler.</summary>
[TestClass]
public sealed class SignalGrpcTests
{
    /// <summary>Checks gRPC unary framing, method descriptor and success or failure status.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(7)]
    public async Task UnaryCall(int status)
    {
        using var handler = new FakeGrpcHandler(status);
        using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new System.Collections.Generic.Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var descriptor = KeyTransparencyServiceReflection.Descriptor.Services[0].FindMethodByName("DistinguishedV2");
        Task<DistinguishedResponse> Send() => client.CallAsync(descriptor, new DistinguishedRequest { Last = 42 },
            DistinguishedResponse.Parser);

        if (status == 0)
            Assert.AreEqual(43UL, (await Send()).TreeHead.TreeHead.TreeSize);
        else
            Assert.AreEqual(status, (await Assert.ThrowsExactlyAsync<SignalGrpcException>(async () => await Send())).StatusCode);
    }

    /// <summary>Reads both provisioning events and validates the gRPC status at end of stream.</summary>
    [TestMethod]
    public async Task ServerStreaming()
    {
        using var invoker = new HttpMessageInvoker(new ProvisioningHandler());
        using var client = new SignalGrpcClient(new Uri("https://localhost"), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        var method = ProvisioningRpc.ProvisioningReflection.Descriptor.Services[0].FindMethodByName("OpenProvisioningSession");
        var events = new List<ProvisioningRpc.ProvisioningSessionEvent>();
        await foreach (var item in client.CallServerStreamingAsync(method,
            new ProvisioningRpc.OpenProvisioningSessionRequest { PublicKey = ByteString.CopyFrom(new byte[1665]) },
            ProvisioningRpc.ProvisioningSessionEvent.Parser))
            events.Add(item);
        Assert.HasCount(2, events);
        Assert.AreEqual("address", events[0].Address.ToStringUtf8());
        Assert.AreEqual("message", events[1].Message.ToStringUtf8());
    }

    /// <summary>Exchanges frames before the client closes its send stream and observes the final status.</summary>
    [TestMethod]
    [DataRow(false, 0)]
    [DataRow(true, 7)]
    public async Task BidirectionalStreaming(bool keys, int status)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var builder = WebApplication.CreateSlimBuilder([]);
        builder.WebHost.ConfigureKestrel(server =>
            server.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2));
        await using var app = builder.Build();
        string path = keys ? "/org.signal.chat.keys.KeysAnonymous/CheckIdentityKeys"
            : "/org.signal.chat.messages.Messages/GetMessages";
        app.MapPost(path, async context =>
        {
            context.Response.ContentType = "application/grpc";
            context.Response.DeclareTrailer("grpc-status");
            byte[] frame = new byte[5];
            for (int i = 0; i < 2; i++)
            {
                await context.Request.Body.ReadExactlyAsync(frame, stop.Token);
                CollectionAssert.AreEqual(new byte[5], frame);
                await context.Response.Body.WriteAsync(frame, stop.Token);
                await context.Response.Body.FlushAsync(stop.Token);
            }
            Assert.AreEqual(0, await context.Request.Body.ReadAsync(frame, stop.Token));
            context.Response.AppendTrailer("grpc-status", status.ToString(System.Globalization.CultureInfo.InvariantCulture));
        });
        await app.StartAsync(stop.Token);
        using var invoker = new HttpMessageInvoker(new SocketsHttpHandler { UseProxy = false });
        using var client = new SignalGrpcClient(new Uri(System.Linq.Enumerable.Single(app.Urls)), invoker,
            new Dictionary<string, string>(), new SignalNetworkOptions(), ownsTransport: false);
        if (keys)
            await Exchange(KeysRpc.KeysReflection.Descriptor.FindTypeByName<Google.Protobuf.Reflection.ServiceDescriptor>("KeysAnonymous")
                .FindMethodByName("CheckIdentityKeys"), KeysRpc.CheckIdentityKeyRequest.Parser, KeysRpc.CheckIdentityKeyResponse.Parser);
        else
            await Exchange(MessagesRpc.MessagesReflection.Descriptor.FindTypeByName<Google.Protobuf.Reflection.ServiceDescriptor>("Messages")
                .FindMethodByName("GetMessages"), MessagesRpc.GetMessagesRequest.Parser, MessagesRpc.GetMessagesResponse.Parser);

        async Task Exchange<TRequest, TResponse>(Google.Protobuf.Reflection.MethodDescriptor method,
            MessageParser<TRequest> requestParser, MessageParser<TResponse> responseParser)
            where TRequest : IMessage<TRequest> where TResponse : IMessage<TResponse>
        {
            var firstReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var replies = client.CallBidirectionalStreamingAsync(method, Requests(), requestParser, responseParser)
                .GetAsyncEnumerator(stop.Token);
            Assert.IsTrue(await replies.MoveNextAsync());
            firstReceived.SetResult();
            Assert.IsTrue(await replies.MoveNextAsync());
            if (status == 0)
                Assert.IsFalse(await replies.MoveNextAsync());
            else
                Assert.AreEqual(status, (await Assert.ThrowsExactlyAsync<SignalGrpcException>(async () =>
                    await replies.MoveNextAsync())).StatusCode);

            async IAsyncEnumerable<TRequest> Requests([EnumeratorCancellation] CancellationToken token = default)
            {
                yield return requestParser.ParseFrom(Array.Empty<byte>());
                await firstReceived.Task.WaitAsync(token);
                yield return requestParser.ParseFrom(Array.Empty<byte>());
            }
        }
    }

    private sealed class ProvisioningHandler : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.AreEqual("/org.signal.chat.provisioning.ProvisioningAnonymous/OpenProvisioningSession",
                request.RequestUri!.AbsolutePath);
            byte[] first = new ProvisioningRpc.ProvisioningSessionEvent { Address = ByteString.CopyFromUtf8("address") }.ToByteArray();
            byte[] second = new ProvisioningRpc.ProvisioningSessionEvent { Message = ByteString.CopyFromUtf8("message") }.ToByteArray();
            byte[] body = new byte[10 + first.Length + second.Length];
            BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(1), first.Length);
            first.CopyTo(body, 5);
            BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(6 + first.Length), second.Length);
            second.CopyTo(body, 10 + first.Length);
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            response.TrailingHeaders.Add("grpc-status", "0");
            return Task.FromResult(response);
        }
    }

    private sealed class FakeGrpcHandler(int status) : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.AreEqual(HttpMethod.Post, request.Method);
            Assert.AreEqual(HttpVersion.Version20, request.Version);
            Assert.AreEqual("/kt_query.KeyTransparencyQueryService/DistinguishedV2", request.RequestUri!.AbsolutePath);
            Assert.AreEqual("application/grpc", request.Content!.Headers.ContentType!.MediaType);
            byte[] frame = await request.Content.ReadAsByteArrayAsync(cancellationToken);
            Assert.AreEqual(0, frame[0]);
            Assert.AreEqual(frame.Length - 5, BinaryPrimitives.ReadInt32BigEndian(frame.AsSpan(1)));
            Assert.AreEqual(42UL, DistinguishedRequest.Parser.ParseFrom(frame.AsSpan(5)).Last);

            byte[] payload = new DistinguishedResponse { TreeHead = new FullTreeHead { TreeHead = new TreeHead { TreeSize = 43 } } }
                .ToByteArray();
            byte[] body = status == 0 ? new byte[5 + payload.Length] : [];
            if (status == 0)
            {
                BinaryPrimitives.WriteInt32BigEndian(body.AsSpan(1), payload.Length);
                payload.CopyTo(body, 5);
            }
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            response.TrailingHeaders.Add("grpc-status", status.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return response;
        }
    }
}
