// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/nitro.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using LibSignal.Attest;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Attest;

/// <summary>Validates Nitro COSE packets using the recorded AWS evidence and timestamps.</summary>
[TestClass]
public sealed class NitroAttestationTests
{
    private const string FirstFixture = "test_cose_sign1_01.dat";

    /// <summary>Validates the certificate and signature for both recorded documents.</summary>
    [TestMethod]
    [DataRow(FirstFixture, 1684362463L)]
    [DataRow("test_cose_sign1_02.dat", 1705432216L)]
    public void RecordedEvidence(string fixture, long timestamp)
    {
        NitroDocument document = NitroAttestation.VerifyDocument(SgxAttestationTests.Read(fixture),
            DateTimeOffset.FromUnixTimeSeconds(timestamp));
        if (fixture != FirstFixture)
        {
            document.ValidatePcrs(new Dictionary<int, ReadOnlyMemory<byte>>
            {
                [0] = Convert.FromHexString("67fdc91606ca9d5e73c35412f7d22397deb3f56ff2365803c66f0924f1dbeb29517fa4a62014b0bf49bd59541e4bcdd7"),
                [1] = Convert.FromHexString("52b919754e1643f4027eeee8ec39cc4a2cb931723de0c93ce5cc8d407467dc4302e86490c01c0d755acfe10dbf657546"),
                [2] = Convert.FromHexString("18e034916997b8e97edfc79e743f70ddcef21a45841a7a8727e2b6d094b1941bd6f988d806df1471025bcccfe35c4572"),
            });
        }
        byte[] wrongPcr = (byte[])document.Pcrs[0].Clone();
        wrongPcr[0] ^= 0xff;
        Assert.ThrowsExactly<AttestationException>(() => document.ValidatePcrs(
            new Dictionary<int, ReadOnlyMemory<byte>> { [0] = wrongPcr }));
    }

    /// <summary>Verifies the canonical COSE signature input byte for byte.</summary>
    [TestMethod]
    public void CanonicalStructure()
    {
        var cose = NitroCoseSign1.Parse(SgxAttestationTests.Read(FirstFixture));
        CollectionAssert.AreEqual(SgxAttestationTests.Read("cose_sign1_canonical.dat"), cose.EncodeSignatureStructure());
    }

    /// <summary>Rejects documents outside their certificate validity intervals.</summary>
    [TestMethod]
    [DataRow(0L)]
    [DataRow(1798020000L)]
    public void InvalidCertificateTime(long time)
    {
        var error = Assert.ThrowsExactly<AttestationException>(() => NitroAttestation.VerifyDocument(
            SgxAttestationTests.Read(FirstFixture), DateTimeOffset.FromUnixTimeSeconds(time)));
        Assert.AreEqual("The Nitro document certificate chain failed validation.", error.Message);
    }

    /// <summary>Rejects modified Nitro signatures and malformed COSE parameters.</summary>
    [TestMethod]
    [DataRow("signature", "Invalid signature for Nitro document.")]
    [DataRow("signature length", "Invalid Nitro COSE header, payload or signature length.")]
    [DataRow("empty payload", "Invalid Nitro COSE header, payload or signature length.")]
    [DataRow("large payload", "Invalid Nitro COSE header, payload or signature length.")]
    [DataRow("header", "Invalid Nitro enclave evidence.")]
    public void InvalidCose(string field, string expected)
    {
        NitroCoseSign1 value = NitroCoseSign1.Parse(SgxAttestationTests.Read(FirstFixture));
        if (field == "signature")
            value.Signature[0] ^= 0xff;
        var writer = new CborWriter();
        writer.WriteStartArray(4);
        writer.WriteByteString(field == "header" ? new byte[] { 1, 2, 3 } : value.Protected);
        writer.WriteStartMap(0);
        writer.WriteEndMap();
        writer.WriteByteString(field switch
        {
            "empty payload" => [],
            "large payload" => new byte[16384],
            _ => value.Payload,
        });
        writer.WriteByteString(field == "signature length" ? new byte[97] : value.Signature);
        writer.WriteEndArray();
        var error = Assert.ThrowsExactly<AttestationException>(() =>
            NitroAttestation.VerifyDocument(writer.Encode(), DateTimeOffset.FromUnixTimeSeconds(1684362463)));
        Assert.AreEqual(expected, error.Message);
    }

    /// <summary>Rejects malformed attestation document fields before certificate or signature validation.</summary>
    [TestMethod]
    [DataRow("non-string key", "Invalid Nitro enclave evidence.")]
    [DataRow("module_id", "Invalid Nitro module ID, digest or timestamp.")]
    [DataRow("digest", "Invalid Nitro module ID, digest or timestamp.")]
    [DataRow("timestamp", "Invalid Nitro module ID, digest or timestamp.")]
    [DataRow("empty PCR map", "The Nitro document has no PCRs.")]
    [DataRow("large PCR map", "Invalid Nitro PCR data.")]
    [DataRow("PCR index", "Invalid Nitro PCR data.")]
    [DataRow("PCR length", "Invalid Nitro PCR data.")]
    [DataRow("empty certificate", "Missing or invalid Nitro certificate data.")]
    [DataRow("certificate length", "Missing or invalid Nitro certificate data.")]
    [DataRow("public_key", "Invalid Nitro document field length for public_key.")]
    [DataRow("user_data", "Invalid Nitro document field length for user_data.")]
    [DataRow("nonce", "Invalid Nitro document field length for nonce.")]
    public void InvalidDocument(string field, string expected)
    {
        NitroCoseSign1 value = NitroCoseSign1.Parse(SgxAttestationTests.Read(FirstFixture));
        var source = new CborReader(value.Payload);
        var fields = new Dictionary<string, ReadOnlyMemory<byte>>(StringComparer.Ordinal);
        source.ReadStartMap();
        while (source.PeekState() != CborReaderState.EndMap)
            fields.Add(source.ReadTextString(), source.ReadEncodedValue());
        source.ReadEndMap();

        var changed = new CborWriter();
        string target = field;
        switch (field)
        {
            case "module_id":
                changed.WriteTextString("");
                break;
            case "digest":
                changed.WriteTextString("SHA256");
                break;
            case "timestamp":
                changed.WriteInt32(0);
                break;
            case "empty PCR map":
            case "large PCR map":
            case "PCR index":
            case "PCR length":
                target = "pcrs";
                int count = field == "empty PCR map" ? 0 : field == "large PCR map" ? 33 : 1;
                changed.WriteStartMap(count);
                for (int i = 0; i < count; i++)
                {
                    changed.WriteInt32(field == "PCR index" ? 32 : i);
                    changed.WriteByteString(new byte[field == "PCR length" ? 8 : 48]);
                }
                changed.WriteEndMap();
                break;
            case "empty certificate":
            case "certificate length":
                target = "certificate";
                changed.WriteByteString(new byte[field == "empty certificate" ? 0 : 1025]);
                break;
            default:
                changed.WriteByteString(new byte[field == "public_key" ? 1025 : 513]);
                break;
        }

        fields[target] = changed.Encode();
        var writer = new CborWriter();
        writer.WriteStartMap(fields.Count);
        foreach (var (name, data) in fields)
        {
            if (name == "non-string key")
                writer.WriteInt32(42);
            else
                writer.WriteTextString(name);
            writer.WriteEncodedValue(data.Span);
        }
        writer.WriteEndMap();
        var cose = new CborWriter();
        cose.WriteStartArray(4);
        cose.WriteByteString(value.Protected);
        cose.WriteStartMap(0);
        cose.WriteEndMap();
        cose.WriteByteString(writer.Encode());
        cose.WriteByteString(value.Signature);
        cose.WriteEndArray();
        AttestationException error = Assert.ThrowsExactly<AttestationException>(() => NitroAttestation.VerifyDocument(
            cose.Encode(), DateTimeOffset.FromUnixTimeSeconds(1684362463)));
        Assert.AreEqual(expected, error.Message);
    }
}
