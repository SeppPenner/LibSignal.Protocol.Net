// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs request/response tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Grpc.KeyTransparencyService;
using Microsoft.VisualStudio.TestTools.UnitTesting;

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

    private sealed class FakeGrpcHandler(int status) : HttpMessageHandler
    {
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
