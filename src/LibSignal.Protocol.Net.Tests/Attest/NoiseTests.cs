// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/tests/hsm_enclave.rs (libsignal v0.110.0).
// NK vectors come from snow 0.10.3 tests/vectors/snow.txt.

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using LibSignal.Attest;
using LibSignal.Attest.Noise;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Attest;

/// <summary>Checks Noise handshake and transport against upstream vectors and HSM scenarios.</summary>
[TestClass]
public sealed class NoiseTests
{
    /// <summary>Reads the upstream SHA-256 and BLAKE2b ChaChaPoly NK transcripts.</summary>
    public static IEnumerable<object[]> Vectors
    {
        get
        {
            using Stream stream = typeof(NoiseTests).Assembly.GetManifestResourceStream("Attest.NoiseNk.json")!;
            using JsonDocument document = JsonDocument.Parse(stream);
            foreach (JsonElement vector in document.RootElement.EnumerateArray())
                yield return [vector.Clone()];
        }
    }

    /// <summary>Checks both handshake packets and both transport directions against snow.</summary>
    [TestMethod]
    [DynamicData(nameof(Vectors))]
    public void NoiseNkKnownAnswer(JsonElement vector)
    {
        NoisePattern pattern = vector.GetProperty("protocol_name").GetString()!.EndsWith("BLAKE2b", StringComparison.Ordinal)
            ? NoisePattern.NkBlake2b : NoisePattern.Nk;
        using var initiator = new NoiseHandshake(pattern, true, Hex(vector, "init_remote_static"),
            Hex(vector, "init_prologue"), Hex(vector, "init_ephemeral"));
        using var responder = new NoiseHandshake(pattern, false, Hex(vector, "resp_static"),
            Hex(vector, "resp_prologue"), Hex(vector, "resp_ephemeral"));

        JsonElement messages = vector.GetProperty("messages");
        CheckHandshake(initiator, responder, messages[0]);
        CheckHandshake(responder, initiator, messages[1]);
        using ClientConnection client = initiator.Complete();
        using ClientConnection server = responder.Complete();
        CollectionAssert.AreEqual(client.GetHandshakeHash(), server.GetHandshakeHash());
        CheckTransport(client, server, messages[2]);
        CheckTransport(server, client, messages[3]);
    }

    /// <summary>Checks the hybrid Noise handshake and multi-packet transport.</summary>
    [TestMethod]
    public void HybridRoundTrip()
    {
        PrivateKey key = PrivateKey.Generate();
        using var initiator = new NoiseHandshake(NoisePattern.NkHfs, true, key.GetPublicKey().GetPublicKeyBytes());
        using var responder = new NoiseHandshake(NoisePattern.NkHfs, false, key.Serialize());

        byte[] request = initiator.Write([]);
        Assert.HasCount(1632, request);
        Assert.HasCount(0, responder.Read(request));
        byte[] response = responder.Write([]);
        Assert.HasCount(1632, response);
        Assert.HasCount(0, initiator.Read(response));
        using ClientConnection client = initiator.Complete();
        using ClientConnection server = responder.Complete();
        CollectionAssert.AreEqual(client.GetHandshakeHash(), server.GetHandshakeHash());
        byte[] payload = RandomNumberGenerator.GetBytes(2 * ClientConnection.MaxPayloadSize + 42);
        byte[] encrypted = client.Send(payload);
        Assert.HasCount(payload.Length + 48, encrypted);
        CollectionAssert.AreEqual(payload, server.Receive(encrypted));
        CollectionAssert.AreEqual(payload, client.Receive(server.Send(payload)));
        Assert.HasCount(0, client.Send([]));
        Assert.HasCount(0, server.Receive([]));
    }

    /// <summary>Replays the pinned Rust hybrid handshake and compares both encrypted transport directions.</summary>
    [TestMethod]
    public void HybridKnownAnswer()
    {
        // Generated with snow 0.10.3 and libsignal v0.110.0's rust/attest/src/snow_resolver.rs.
        // The responder static and ephemeral inputs were 0x11 and 0x44 repeated.
        // The initiator used fixed ephemeral bytes of 0x22 and a KEM key generation seed of 0x33.
        using Stream stream = typeof(NoiseTests).Assembly.GetManifestResourceStream("Attest.NoiseHybrid.json")!;
        using JsonDocument document = JsonDocument.Parse(stream);
        JsonElement vector = document.RootElement;
        using var initiator = new NoiseHandshake(NoisePattern.NkHfs, true, Hex(vector, "responder_public"),
            fixedEphemeral: Enumerable.Repeat((byte)0x22, 32).ToArray());
        CollectionAssert.AreEqual(Hex(vector, "request"), initiator.Write([], Enumerable.Repeat((byte)0x33, 64).ToArray()));
        Assert.HasCount(0, initiator.Read(Hex(vector, "response")));
        using ClientConnection connection = initiator.Complete();
        CollectionAssert.AreEqual(Hex(vector, "hash"), connection.GetHandshakeHash());
        CollectionAssert.AreEqual(Hex(vector, "client"), connection.Send("client packet"u8));
        CollectionAssert.AreEqual("server packet"u8.ToArray(), connection.Receive(Hex(vector, "server")));
    }

    /// <summary>Checks the HSM's selected measurement and exercises both established transport directions.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void HsmMeasurement(bool trusted)
    {
        PrivateKey key = PrivateKey.Generate();
        byte[] code = Enumerable.Repeat((byte)1, 32).ToArray();
        using var client = new HsmEnclaveClient(key.GetPublicKey().GetPublicKeyBytes(), [code]);
        using var responder = new NoiseHandshake(NoisePattern.Nk, false, key.Serialize());
        CollectionAssert.AreEqual(code, responder.Read(client.GetInitialRequest()));
        byte[] response = responder.Write(trusted ? code : Enumerable.Repeat((byte)2, 32).ToArray());
        Assert.HasCount(80, response);
        if (!trusted)
        {
            Assert.ThrowsExactly<CryptographicException>(() => client.Complete(response));
            return;
        }

        using ClientConnection server = responder.Complete();
        using ClientConnection connection = client.Complete(response);
        byte[] serverPacket = server.Send([7, 8, 9]);
        byte[] clientPacket = connection.Send([10, 11, 12]);
        Assert.HasCount(19, serverPacket);
        Assert.HasCount(19, clientPacket);
        CollectionAssert.AreEqual(new byte[] { 7, 8, 9 }, connection.Receive(serverPacket));
        CollectionAssert.AreEqual(new byte[] { 10, 11, 12 }, server.Receive(clientPacket));
    }

    private static void CheckHandshake(NoiseHandshake sender, NoiseHandshake receiver, JsonElement message)
    {
        byte[] plaintext = Hex(message, "payload");
        byte[] ciphertext = sender.Write(plaintext);
        CollectionAssert.AreEqual(Hex(message, "ciphertext"), ciphertext);
        CollectionAssert.AreEqual(plaintext, receiver.Read(ciphertext));
    }

    private static void CheckTransport(ClientConnection sender, ClientConnection receiver, JsonElement message)
    {
        byte[] plaintext = Hex(message, "payload");
        byte[] ciphertext = sender.Send(plaintext);
        CollectionAssert.AreEqual(Hex(message, "ciphertext"), ciphertext);
        CollectionAssert.AreEqual(plaintext, receiver.Receive(ciphertext));
    }

    private static byte[] Hex(JsonElement source, string key) => Convert.FromHexString(source.GetProperty(key).GetString()!);
}
