// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Verifies that Signal encodings survive parsing by both implementations.</summary>
[TestClass]
public sealed class MessageInteropTest
{
    /// <summary>Cross-checks official and .NET serialization of error reports and plaintext wrappers.</summary>
    [TestMethod]
    public async Task DecryptionErrorAndPlaintextRoundTrip()
    {
        OfficialParty official = await OfficialParty.createAsync();
        var dotnet = new NetParty();
        var original = await SessionInteropTest.InitiateFromDotNetAsync(dotnet, official);
        const ulong timestamp = 1762345678123;
        uint deviceId = dotnet.Address.DeviceId.Value;
        var error = DecryptionErrorMessage.ForOriginal(original.Ciphertext, CiphertextMessageType.PreKey,
            new Timestamp(timestamp), deviceId);
        byte[] errorBytes = error.Serialize();
        byte[] plaintext = PlaintextContent.FromDecryptionError(error).Serialize();
        JsonElement officialMessages = await Oracle.Instance.callAsync("createDecryptionError",
            new { original = original.Ciphertext, original.Type, timestamp, deviceId });
        byte[] officialError = officialMessages.GetProperty("error").GetBytesFromBase64();
        byte[] officialPlaintext = officialMessages.GetProperty("plaintext").GetBytesFromBase64();
        CollectionAssert.AreEqual(errorBytes, officialError);
        CollectionAssert.AreEqual(plaintext, officialPlaintext);
        await AssertRoundTripAsync("decryptionError", errorBytes);
        await AssertRoundTripAsync("plaintext", plaintext);
        var recovered = PlaintextContent.ExtractDecryptionError(PlaintextContent.Deserialize(officialPlaintext).Body.Span);
        Assert.AreEqual(error.RatchetKey, recovered.RatchetKey);
        Assert.AreEqual(error.Timestamp, recovered.Timestamp);
        Assert.AreEqual(error.DeviceId, recovered.DeviceId);
    }

    internal static async Task AssertRoundTripAsync(string kind, byte[] bytes)
    {
        JsonElement result = await Oracle.Instance.callAsync("parseMessage", new { kind, message = bytes });
        CollectionAssert.AreEqual(bytes, result.GetProperty("serialized").GetBytesFromBase64());
        byte[] roundTrip = kind switch
        {
            "preKey" => PreKeySignalMessage.Deserialize(bytes).Serialize(),
            "signal" => SignalMessage.Deserialize(bytes).Serialize(),
            "senderKey" => SenderKeyMessage.Deserialize(bytes).Serialize(),
            "senderKeyDistribution" => SenderKeyDistributionMessage.Deserialize(bytes).Serialize(),
            "decryptionError" => DecryptionErrorMessage.Deserialize(bytes).Serialize(),
            "plaintext" => PlaintextContent.Deserialize(bytes).Serialize(),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        CollectionAssert.AreEqual(bytes, roundTrip);
    }
}
