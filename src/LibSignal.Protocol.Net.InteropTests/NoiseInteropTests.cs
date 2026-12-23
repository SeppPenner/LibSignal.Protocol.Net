// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/attest/src/hsm_enclave.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Attest;
using LibSignal.Attest.Noise;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exercises the managed Noise responder against the official HSM initiator.</summary>
[TestClass]
public sealed class NoiseInteropTests
{
    /// <summary>Checks official and managed attestation against both recorded SGX handshake starts.</summary>
    [TestMethod]
    [DataRow("cdsi")]
    [DataRow("svr2")]
    public async Task RecordedSgxAttestation(string service)
    {
        byte[] measurement = ReadFixture($"{service}.mrenclave");
        byte[] attestation = ReadFixture($"{service}.handshakestart");
        long timestamp = BinaryPrimitives.ReadInt64BigEndian(ReadFixture($"{service}.timestamp"));
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(timestamp);
        using EnclaveHandshake managed = service == "cdsi"
            ? Cds2Attestation.Start(measurement, attestation, now)
            : Svr2Attestation.Start(measurement, attestation, now);
        JsonElement official = await Oracle.Instance.callAsync("sgxAttest", new { service, measurement, attestation, timestamp });
        Assert.AreEqual(official.GetProperty("requestLength").GetInt32(), managed.GetInitialRequest().Length);
    }

    /// <summary>Establishes an HSM channel and exchanges authenticated messages in both directions.</summary>
    [TestMethod]
    public async Task HsmNoiseRoundTrip()
    {
        PrivateKey serverKey = PrivateKey.Generate();
        byte[] codeHash = RandomNumberGenerator.GetBytes(32);
        JsonElement hello = await Oracle.Instance.callAsync("hsmOpen", new
        {
            key = serverKey.GetPublicKey().GetPublicKeyBytes(),
            codeHash,
        });
        using var responder = new NoiseHandshake(NoisePattern.Nk, false, serverKey.Serialize());
        CollectionAssert.AreEqual(codeHash, responder.Read(hello.GetProperty("request").GetBytesFromBase64()));
        byte[] response = responder.Write(codeHash);
        using ClientConnection server = responder.Complete();
        byte[] message = RandomNumberGenerator.GetBytes(ClientConnection.MaxPayloadSize + 10);
        JsonElement exchanged = await Oracle.Instance.callAsync("hsmExchange", new { response, packet = server.Send(message) });
        CollectionAssert.AreEqual(message, exchanged.GetProperty("message").GetBytesFromBase64());
        CollectionAssert.AreEqual(message, server.Receive(exchanged.GetProperty("packet").GetBytesFromBase64()));
    }

    private static byte[] ReadFixture(string file)
    {
        using Stream stream = typeof(NoiseInteropTests).Assembly.GetManifestResourceStream($"Attest.Interop.{file}")!;
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }
}
