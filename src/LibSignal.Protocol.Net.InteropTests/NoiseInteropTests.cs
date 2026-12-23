// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/attest/src/hsm_enclave.rs (libsignal v0.110.0).

#nullable enable

using System;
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
}
