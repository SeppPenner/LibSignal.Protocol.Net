// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/provisioning.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipelines;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Net;
using LibSignal.Provisioning;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Rpc = LibSignal.Net.Grpc.Provisioning;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the secondary-device provisioning stream against a local service fake.</summary>
[TestClass]
public sealed partial class SignalProvisioningSessionTests
{
    private static readonly ByteString Address = ByteString.CopyFromUtf8("abcdefghijklmnop");

    /// <summary>Reads the address and authenticates a message encrypted to the uploaded public key.</summary>
    [TestMethod]
    [DataRow(ProvisioningType.Link)]
    [DataRow(ProvisioningType.Rereg)]
    public async Task ProvisioningRoundTrip(ProvisioningType type)
    {
        using var server = new ProvisioningHandler(new Rpc.ProvisioningSessionEvent { Address = Address });
        using var client = server.CreateClient();
        await using var session = client.OpenProvisioningSession(type);
        ProvisioningQrCode qr = await session.GetQrCodeAsync();
        Assert.AreEqual(Address, qr.Address);
        Assert.IsNotNull(server.PublicKey);
        Assert.IsTrue(ProvisioningCipherV2.PublicKeyHashMatches(server.PublicKey.Span, qr.PublicKeyHash));
        ProvisioningQrCode second = await session.GetQrCodeAsync();
        CollectionAssert.AreEqual(qr.PresharedKey, second.PresharedKey);
        Assert.AreNotSame(qr.PresharedKey, second.PresharedKey);
        byte[] text = "test envelope"u8.ToArray();
        EncryptedProvisioningMessage encrypted = ProvisioningCipherV2.Encrypt(server.PublicKey.Span, qr.PresharedKey, text, type);
        await server.SendAsync(new Rpc.ProvisioningSessionEvent { Message = ByteString.CopyFrom(encrypted.Envelope) });
        await server.CompleteAsync();
        DecryptedProvisioningMessage received = await session.ReceiveAsync();
        CollectionAssert.AreEqual(text, received.Message);
        CollectionAssert.AreEqual(encrypted.ProvisionTimeSecret, received.ProvisionTimeSecret);
        CollectionAssert.AreEqual(encrypted.SecondaryUid, received.SecondaryUid);
        await Assert.ThrowsExactlyAsync<ObjectDisposedException>(() => session.ReceiveAsync());
    }

    /// <summary>Rejects missing, malformed and misordered first events.</summary>
    [TestMethod]
    [DataRow(0, "closed before sending an address")]
    [DataRow(1, "event has no contents")]
    [DataRow(2, "envelope before the address")]
    [DataRow(3, "Malformed provisioning address")]
    public async Task AddressErrors(int scenario, string message)
    {
        Rpc.ProvisioningSessionEvent? first = scenario switch
        {
            1 => new Rpc.ProvisioningSessionEvent(),
            2 => new Rpc.ProvisioningSessionEvent { Message = ByteString.Empty },
            3 => new Rpc.ProvisioningSessionEvent { Address = ByteString.Empty },
            _ => null,
        };
        using var server = new ProvisioningHandler(first, closeImmediately: true);
        using var client = server.CreateClient();
        await using var session = client.OpenProvisioningSession(ProvisioningType.Link);
        var outcome = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => session.GetQrCodeAsync());
        StringAssert.Contains(outcome.Message, message);
    }

    /// <summary>Rejects a duplicate address, an unexpected end and an invalid envelope.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task EnvelopeErrors(int scenario)
    {
        using var server = new ProvisioningHandler(new Rpc.ProvisioningSessionEvent { Address = Address });
        using var client = server.CreateClient();
        await using var session = client.OpenProvisioningSession(ProvisioningType.Link);
        await session.GetQrCodeAsync();
        if (scenario == 1)
            await server.SendAsync(new Rpc.ProvisioningSessionEvent { Address = Address });
        if (scenario == 2)
            await server.SendAsync(new Rpc.ProvisioningSessionEvent { Message = ByteString.CopyFrom([1, 2, 3]) });
        await server.CompleteAsync();
        if (scenario == 2)
            Assert.AreEqual(ProvisioningReceiveError.InvalidEnvelope,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningReceiveError>>(() => session.ReceiveAsync())).Error);
        else
            StringAssert.Contains((await Assert.ThrowsExactlyAsync<InvalidDataException>(() => session.ReceiveAsync())).Message,
                scenario == 0 ? "closed before sending an envelope" : "second provisioning address");
    }

    /// <summary>Maps the server's structured stream timeout and rejects malformed closure details.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    public async Task StreamClosureDetails(int scenario)
    {
        string details = EncodeClosureDetails(scenario);
        using var server = new ProvisioningHandler(new Rpc.ProvisioningSessionEvent { Address = Address },
            closeImmediately: true, closureDetails: details);
        using var client = server.CreateClient();
        await using var session = client.OpenProvisioningSession(ProvisioningType.Link);
        await session.GetQrCodeAsync();
        if (scenario == 1)
            Assert.AreEqual(ProvisioningReceiveError.SessionExpired,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningReceiveError>>(() => session.ReceiveAsync())).Error);
        else
        {
            var error = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => session.ReceiveAsync());
            Assert.AreEqual(scenario == 2 ? "Missing provisioning closure reason." :
                "The provisioning stream closed without a single closure reason.", error.Message);
        }
    }

    private static string EncodeClosureDetails(int scenario)
    {
        var reason = new Any
        {
            TypeUrl = "type.googleapis.com/google.rpc.ErrorInfo",
            Value = Encode(stream =>
            {
                stream.WriteTag(1, WireFormat.WireType.LengthDelimited);
                stream.WriteString("STREAM_CLOSED");
                stream.WriteTag(2, WireFormat.WireType.LengthDelimited);
                stream.WriteString("grpc.chat.signal.org");
            }),
        };
        var closure = Any.Pack(scenario == 2 ? new Rpc.ProvisioningSessionStreamClosed() :
            new Rpc.ProvisioningSessionStreamClosed { Timeout = new Empty() });
        return Encode(stream =>
        {
            stream.WriteTag(3, WireFormat.WireType.LengthDelimited);
            stream.WriteMessage(reason);
            for (int i = 0; i < (scenario == 0 ? 0 : scenario == 3 ? 2 : 1); i++)
            {
                stream.WriteTag(3, WireFormat.WireType.LengthDelimited);
                stream.WriteMessage(closure);
            }
        }).ToBase64();
    }

    private static ByteString Encode(Action<CodedOutputStream> write)
    {
        using var bytes = new MemoryStream();
        using var stream = new CodedOutputStream(bytes, leaveOpen: true);
        write(stream);
        stream.Flush();
        return ByteString.CopyFrom(bytes.ToArray());
    }

    private sealed class ProvisioningHandler(Rpc.ProvisioningSessionEvent? first, bool closeImmediately = false,
        string? closureDetails = null, int status = 0, ByteString? expectedKey = null) : HttpMessageHandler
    {
        private readonly Pipe pipe = new();
        internal ByteString? PublicKey { get; private set; }
        internal int Calls { get; private set; }

        internal SignalGrpcClient CreateClient() => new(new Uri("https://localhost"),
            new HttpMessageInvoker(this, disposeHandler: false), new Dictionary<string, string> { ["authorization"] = "Basic dGVzdDp0ZXN0" },
            new SignalNetworkOptions { StreamingRequestTimeout = TimeSpan.FromSeconds(10) }, ownsTransport: true);

        internal async Task SendAsync(Rpc.ProvisioningSessionEvent item, CancellationToken token = default)
        {
            var frame = new byte[item.CalculateSize() + 5];
            BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(1), frame.Length - 5);
            item.WriteTo(frame.AsSpan(5));
            await pipe.Writer.WriteAsync(frame, token);
        }

        internal ValueTask CompleteAsync() => pipe.Writer.CompleteAsync();

        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Assert.AreEqual("/org.signal.chat.provisioning.ProvisioningAnonymous/OpenProvisioningSession",
                request.RequestUri!.AbsolutePath);
            Assert.AreEqual(HttpMethod.Post, request.Method);
            Assert.AreEqual(HttpVersion.Version20, request.Version);
            Assert.IsNull(request.Headers.Authorization);
            byte[] data = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            Assert.AreEqual(0, data[0]);
            Assert.AreEqual(data.Length - 5, BinaryPrimitives.ReadInt32BigEndian(data.AsSpan(1, 4)));
            PublicKey = Rpc.OpenProvisioningSessionRequest.Parser.ParseFrom(data.AsSpan(5)).PublicKey;
            Assert.AreEqual(ProvisioningCipherV2.PublicKeySize, PublicKey.Length);
            if (expectedKey is not null)
                Assert.AreEqual(expectedKey, PublicKey);
            if (first is not null)
                await SendAsync(first, cancellationToken);
            if (closeImmediately)
                await CompleteAsync();

            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(pipe.Reader.AsStream()) };
            response.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            response.TrailingHeaders.Add("grpc-status", (closureDetails is not null ? 10 : status).ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (closureDetails is not null)
                response.TrailingHeaders.Add("grpc-status-details-bin", closureDetails);
            return response;
        }
    }
}
