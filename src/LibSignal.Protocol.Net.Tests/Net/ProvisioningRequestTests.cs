// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/chat/server_requests.rs tests (libsignal v0.110.0).

#nullable enable

using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Net.Grpc.TextSecure;
using LibSignal.Net.Proto.Chat;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the shared legacy WebSocket provisioning request decoder.</summary>
[TestClass]
public sealed class ProvisioningRequestTests
{
    /// <summary>Decodes the original provisioning address carried by a server request.</summary>
    [TestMethod]
    public void OriginalProvisioningAddress()
    {
        const string address = "addr-for-qr-code";
        var wire = new WebSocketRequestMessage
        {
            Id = 1, Verb = "PUT", Path = "/v1/address", Body = new ProvisioningAddress { Address = address }.ToByteString(),
        };
        var result = Assert.IsInstanceOfType<ProvisioningRequest.Address>(ProvisioningRequest.Decode(wire));
        Assert.AreEqual(address, result.Value);
    }

    /// <summary>Retains the original serialized provisioning envelope without attempting to decrypt it.</summary>
    [TestMethod]
    public void OriginalProvisioningEnvelope()
    {
        var envelope = ByteString.CopyFromUtf8("encoded provisioning envelope");
        var wire = new WebSocketRequestMessage { Id = 1, Verb = "PUT", Path = "/v1/message", Body = envelope };
        var result = Assert.IsInstanceOfType<ProvisioningRequest.Envelope>(ProvisioningRequest.Decode(wire));
        Assert.AreEqual(envelope, result.Value);
    }

    /// <summary>Distinguishes the four original invalid provisioning request forms.</summary>
    [TestMethod]
    [DataRow("GET", "/v1/message", null, "UnexpectedVerb", "GET")]
    [DataRow("PUT", "/v1/address", "not valid protobuf", "MalformedBody", null)]
    [DataRow("PUT", null, null, "MissingPath", null)]
    [DataRow("PUT", "/absolute-nonsense", null, "UnrecognizedPath", "/absolute-nonsense")]
    public void OriginalMalformedProvisioningEvents(string verb, string? path, string? body, string expected, string? input)
    {
        var wire = new WebSocketRequestMessage { Verb = verb };
        if (path is not null) wire.Path = path;
        if (body is not null) wire.Body = ByteString.CopyFromUtf8(body);
        var result = Assert.IsInstanceOfType<ProvisioningRequest.Rejected>(ProvisioningRequest.Decode(wire));
        Assert.AreEqual(expected, result.Error.ToString());
        Assert.AreEqual(input, result.Input);
        if (body is not null)
            Assert.IsNotNull(result.Cause);
        else
            Assert.IsNull(result.Cause);
    }
}
