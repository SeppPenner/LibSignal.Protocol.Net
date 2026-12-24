// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/dcap.rs, cds2.rs, svr2.rs and sgx_session.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LibSignal.Attest;
using LibSignal.Attest.Dcap;
using LibSignal.Attest.Noise;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Cds = LibSignal.Attest.Proto.Cds2;
using Svr = LibSignal.Attest.Proto.Svr;

namespace LibSignal.Protocol.Net.Tests.Attest;

/// <summary>Verifies SGX evidence and its effects on the enclave handshake using recorded test times.</summary>
[TestClass]
public sealed class SgxAttestationTests
{
    /// <summary>Checks validation against the recorded CDSI measurement, public key and advisory list.</summary>
    [TestMethod]
    public void RecordedCds2()
    {
        byte[] measurement = Read("cdsi.mrenclave");
        byte[] message = Read("cdsi.handshakestart");
        DateTimeOffset now = Time("cdsi.timestamp");
        string[] advisories = Advisories("cdsi.advisories");
        Cds.ClientHandshakeStart start = Cds.ClientHandshakeStart.Parser.ParseFrom(message);
        foreach (string[] accepted in new[] { advisories, [.. advisories, "INTEL-SA-1234"] })
        {
            var claims = SgxAttestation.Verify(start.Evidence.Memory, start.Endorsement.Memory, measurement, accepted, now);
            CollectionAssert.AreEqual(Read("cdsi.pubkey"), claims["pk"]);
        }

        using EnclaveHandshake handshake = Cds2Attestation.Start(measurement, message, now);
        Assert.HasCount(1632, handshake.GetInitialRequest());
        Assert.ThrowsExactly<AttestationException>(() =>
            SgxAttestation.Verify(start.Evidence.Memory, start.Endorsement.Memory, measurement, [], now));
        Assert.ThrowsExactly<AttestationException>(() =>
            SgxAttestation.Verify(start.Evidence.Memory, start.Endorsement.Memory, measurement, advisories, now.AddYears(2)));
        Assert.ThrowsExactly<AttestationException>(() =>
            SgxAttestation.Verify(start.Evidence.Memory, start.Endorsement.Memory, new byte[32], advisories, now));
    }

    /// <summary>Checks validation of the recorded SVR2 configuration and rejects an incorrect group ID.</summary>
    [TestMethod]
    public void RecordedSvr2()
    {
        byte[] measurement = Read("svr2.mrenclave");
        byte[] message = Read("svr2.handshakestart");
        DateTimeOffset now = Time("svr2.timestamp");
        RaftConfig config = RaftConfig.FromProtobuf(Svr.RaftGroupConfig.Parser.ParseFrom(Read("svr2.group_config")));
        string[] advisories = Advisories("svr2.advisories");
        using EnclaveHandshake handshake = Svr2Attestation.Start(measurement, message, now, config, advisories);
        Assert.HasCount(1632, handshake.GetInitialRequest());
        Assert.ThrowsExactly<AttestationException>(() =>
            Svr2Attestation.Start(measurement, message, now, config with { GroupId = 0 }, advisories));
    }

    /// <summary>Checks each attested Raft field against the expected configuration.</summary>
    [TestMethod]
    [DataRow(3u, 4u, 1u, 12345UL, 2, 604800u, false, true)]
    [DataRow(2u, 4u, 1u, 12345UL, 2, 604800u, false, false)]
    [DataRow(3u, 3u, 1u, 12345UL, 2, 604800u, false, false)]
    [DataRow(3u, 4u, 0u, 12345UL, 2, 604800u, false, false)]
    [DataRow(3u, 4u, 1u, 54321UL, 2, 604800u, false, false)]
    [DataRow(3u, 4u, 1u, 12345UL, 4, 604800u, false, false)]
    [DataRow(3u, 4u, 1u, 12345UL, 2, 604801u, false, false)]
    [DataRow(3u, 4u, 1u, 12345UL, 2, 604800u, true, false)]
    public void RaftConfigFields(uint min, uint max, uint superMajority, ulong groupId, int databaseVersion,
        uint attestationTimeout, bool simulated, bool valid)
    {
        var expected = new RaftConfig(3, 4, 1, 12345, 2, 604800, false);
        var attested = new Svr.RaftGroupConfig
        {
            MinVotingReplicas = min,
            MaxVotingReplicas = max,
            SuperMajority = superMajority,
            GroupId = groupId,
            DbVersion = (Svr.DatabaseVersion)databaseVersion,
            AttestationTimeout = attestationTimeout,
            Simulated = simulated,
        };
        var claims = new EnclaveClaims(new byte[32], attested, null);
        if (valid)
        {
            claims.Validate(expected, enforceSgxMinimum: false);
            Assert.AreEqual(attested, expected.ToProtobuf());
        }
        else
        {
            Assert.ThrowsExactly<AttestationException>(() => claims.Validate(expected, enforceSgxMinimum: false));
        }
    }

    /// <summary>Completes both Noise variants with the private key for the 2022 CDS2 SGX fixture.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void RecordedSession(bool hybrid)
    {
        byte[] measurement = Convert.FromHexString(Encoding.ASCII.GetString(Read("cds2_test.mrenclave")));
        byte[] evidence = Read("cds2_test.evidence");
        byte[] endorsements = Read("cds2_test.endorsements");
        DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(1655857680000);
        var claims = EnclaveHandshake.VerifySgx(measurement, evidence, endorsements, [], now, allowHistoricFixture: true);
        byte[] key = Convert.FromHexString(Encoding.ASCII.GetString(Read("cds2_test.privatekey")));
        CollectionAssert.AreEqual(PrivateKey.Deserialize(key).GetPublicKey().GetPublicKeyBytes(), claims.PublicKey);
        Assert.ThrowsExactly<AttestationException>(() => EnclaveHandshake.VerifySgx(measurement, evidence, endorsements, [], now));

        NoisePattern pattern = hybrid ? NoisePattern.NkHfs : NoisePattern.Nk;
        using var initiation = new EnclaveHandshake(claims, pattern);
        using var responder = new NoiseHandshake(pattern, false, key);
        Assert.HasCount(0, responder.Read(initiation.GetInitialRequest()));
        byte[] response = responder.Write([]);
        if (!hybrid)
            Assert.HasCount(48, response);
        using ClientConnection connection = initiation.Complete(response);
        using ClientConnection server = responder.Complete();
        CollectionAssert.AreEqual(connection.GetHandshakeHash(), server.GetHandshakeHash());
        byte[] fromServer = server.Send([7, 8, 9]);
        byte[] fromClient = connection.Send([10, 11, 12]);
        Assert.HasCount(19, fromServer);
        Assert.HasCount(19, fromClient);
        CollectionAssert.AreEqual(new byte[] { 7, 8, 9 }, connection.Receive(fromServer));
        CollectionAssert.AreEqual(new byte[] { 10, 11, 12 }, server.Receive(fromClient));
    }

    /// <summary>Rejects both alternate responder private keys against the key attested in the recorded quote.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void RecordedSessionRejectsWrongPrivateKey(bool clamp)
    {
        byte[] key = Enumerable.Repeat((byte)1, 32).ToArray();
        if (clamp)
        {
            key[0] &= 0xf8;
            key[31] = (byte)((key[31] & 0x7f) | 0x40);
        }

        byte[] measurement = Convert.FromHexString(Encoding.ASCII.GetString(Read("cds2_test.mrenclave")));
        var claims = EnclaveHandshake.VerifySgx(measurement, Read("cds2_test.evidence"), Read("cds2_test.endorsements"),
            [], DateTimeOffset.FromUnixTimeMilliseconds(1655857680000), allowHistoricFixture: true);
        using var initiation = new EnclaveHandshake(claims, NoisePattern.Nk);
        using var responder = new NoiseHandshake(NoisePattern.Nk, false, key);
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => responder.Read(initiation.GetInitialRequest()));
    }

    /// <summary>Checks the start and end of the PCK revocation interval after the session clock adjustment.</summary>
    [TestMethod]
    [DataRow(0, true)]
    [DataRow(-1, false)]
    [DataRow(2592000, false)]
    [DataRow(2591999, true)]
    public void RecordedSessionClockSkew(int secondsFromStart, bool valid)
    {
        byte[] measurement = Convert.FromHexString(Encoding.ASCII.GetString(Read("cds2_test.mrenclave")));
        byte[] evidence = Read("cds2_test.evidence");
        byte[] endorsements = Read("cds2_test.endorsements");
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1655846111).AddDays(-1).AddSeconds(secondsFromStart);
        EnclaveClaims Verify() => EnclaveHandshake.VerifySgx(measurement, evidence, endorsements, [], now, allowHistoricFixture: true);

        if (valid)
            Assert.HasCount(32, Verify().PublicKey);
        else
            StringAssert.Contains(Assert.ThrowsExactly<AttestationException>(() => Verify()).Message,
                "validity interval for SGX revocation list");
    }

    /// <summary>Reads the same metric values as the upstream DCAP fixture test.</summary>
    [TestMethod]
    public void Metrics()
    {
        var metrics = SgxAttestation.ExtractMetrics(Read("dcap.evidence"), Read("dcap.endorsements"));
        Assert.AreEqual(1676670969L, metrics["tcb_info_expiration_ts"]);
        Assert.AreEqual(1526899810L, metrics["tcb_signer_not_before_ts"]);
        Assert.AreEqual(1747824610L, metrics["tcb_signer_not_after_ts"]);
    }

    /// <summary>Parses both Intel TCB info layouts and checks the first level's values.</summary>
    [TestMethod]
    [DataRow(2)]
    [DataRow(3)]
    public void ParseTcbInfo(int version)
    {
        using JsonDocument document = JsonDocument.Parse(Read($"tcb_info_v{version}.json"));
        TcbInfo tcb = SgxCollateral.ParseTcbInfo(document.RootElement);
        CollectionAssert.AreEqual(Convert.FromHexString("00606A000000"), tcb.Fmspc);
        var level = tcb.Levels[0];
        Assert.AreEqual("SWHardeningNeeded", level.Status);
        Assert.AreEqual(version == 3, level.Advisories.Contains("INTEL-SA-00657", StringComparer.Ordinal));
        CollectionAssert.AreEqual(new byte[] { 7, 9, 3, 3, 255, 255, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, level.Components);
    }

    /// <summary>Checks PCK extension decoding against the upstream certificate extension fixture.</summary>
    [TestMethod]
    public void ParsePckExtension()
    {
        SgxPckExtension extension = SgxPckExtension.Parse(Read("sgx_x509_extension.der"));
        CollectionAssert.AreEqual(new byte[2], extension.PceId);
        Assert.AreEqual((ushort)11, extension.PceSvn);
        Assert.AreEqual((byte)4, extension.Components[0]);
    }

    /// <summary>Reads both Open Enclave custom claim name formats and verifies strict buffer accounting.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void CustomClaims(bool terminated)
    {
        string[] names = ["first_claim", "SECOND CLAIM", "\U0001F949 Claim"];
        byte[][] values = ["foo"u8.ToArray(), "bar"u8.ToArray(), "baz"u8.ToArray()];
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer, Encoding.UTF8, leaveOpen: true);
        writer.Write(1UL);
        writer.Write((ulong)names.Length);
        for (int i = 0; i < names.Length; i++)
        {
            byte[] name = Encoding.UTF8.GetBytes(names[i] + (terminated ? "\0" : ""));
            writer.Write((ulong)name.Length);
            writer.Write((ulong)values[i].Length);
            writer.Write(name);
            writer.Write(values[i]);
        }
        byte[] source = buffer.ToArray();
        var parsed = SgxEvidence.ParseClaims(source);
        Assert.HasCount(names.Length, parsed);
        for (int i = 0; i < names.Length; i++)
            CollectionAssert.AreEqual(values[i], parsed[names[i]]);
        Assert.ThrowsExactly<AttestationException>(() => SgxEvidence.ParseClaims(source.AsSpan(0, 16)));
        Assert.HasCount(0, SgxEvidence.ParseClaims([1, .. new byte[15]]));
    }

    /// <summary>Parses and verifies quote signatures from the older recorded DCAP evidence files.</summary>
    [TestMethod]
    [DataRow("dcap")]
    [DataRow("dcap_v3")]
    [DataRow("dcap-expired")]
    public void RecordedQuoteSignatures(string fixture)
    {
        using var quote = new SgxEvidence(Read($"{fixture}.evidence"));
        quote.VerifySignatures();
        byte[] key = Read($"{fixture}.pubkey");
        CollectionAssert.AreEqual(key.Length == 32 ? key : Convert.FromHexString(Encoding.ASCII.GetString(key).Trim()),
            quote.Claims["pk"]);
        if (fixture == "dcap")
            Assert.IsTrue(quote.EnclaveMeasurement.SequenceEqual(
                Convert.FromHexString("337ac97ce088a132daeb1308ea3159f807de4a827e875b2c90ce21bf4751196f")));
        Assert.ThrowsExactly<AttestationException>(() => SgxAttestation.Verify(Read($"{fixture}.evidence"),
            Read($"{fixture}.endorsements"), quote.EnclaveMeasurement, [], DateTimeOffset.FromUnixTimeSeconds(1798020000)));
    }

    /// <summary>Rejects an unsupported quote version, certification key type, or missing signature section.</summary>
    [TestMethod]
    [DataRow("version", "Expected an SGX quote v3 using ECDSA P-256.")]
    [DataRow("key type", "Expected an SGX quote v3 using ECDSA P-256.")]
    [DataRow("certification type", "Missing PCK certificate chain in the SGX quote.")]
    [DataRow("truncation", "Expected an SGX quote v3 using ECDSA P-256.")]
    public void BadQuoteEncoding(string variant, string expected)
    {
        byte[] source = Read("dcap.evidence");
        switch (variant)
        {
            case "version":
                source[0] = 4;
                break;
            case "key type":
                source[2] = 3;
                break;
            case "certification type":
                int authLength = BinaryPrimitives.ReadUInt16LittleEndian(source.AsSpan(436 + 576));
                source[436 + 578 + authLength]++;
                break;
            default:
                source = source[..432];
                break;
        }
        Assert.AreEqual(expected, Assert.ThrowsExactly<AttestationException>(() => new SgxEvidence(source)).Message);
    }

    /// <summary>Checks signature and report-data rejection at each signed layer of the upstream quote fixture.</summary>
    [TestMethod]
    [DataRow("ISV body", 48, "Invalid SGX ECDSA signature.")]
    [DataRow("ISV measurement", 112, "Invalid SGX ECDSA signature.")]
    [DataRow("ISV signature", 436, "Invalid SGX ECDSA signature.")]
    [DataRow("QE report", 564, "Invalid SGX ECDSA signature.")]
    [DataRow("QE signer", 692, "Invalid SGX ECDSA signature.")]
    [DataRow("QE signature", 948, "Invalid SGX ECDSA signature.")]
    [DataRow("attestation key binding", 500, "SGX report data does not bind the attested payload.")]
    [DataRow("QE report data", 884, "Invalid SGX ECDSA signature.")]
    [DataRow("QE authentication data", 1014, "SGX report data does not bind the attested payload.")]
    public void QuoteVerificationLayers(string layer, int offset, string expected)
    {
        byte[] source = Read("dcap.evidence");
        source[offset] ^= 1;
        using var quote = new SgxEvidence(source);
        Assert.AreEqual(expected, Assert.ThrowsExactly<AttestationException>(quote.VerifySignatures).Message, layer);
    }

    /// <summary>Rejects tampering to the quote, its signatures, and its custom claim payload.</summary>
    [TestMethod]
    [DataRow(12)]
    [DataRow(112)]
    [DataRow(436)]
    [DataRow(948)]
    [DataRow(-1)]
    public void RejectsModifiedQuote(int offset)
    {
        byte[] measurement = Read("cdsi.mrenclave");
        Cds.ClientHandshakeStart start = Cds.ClientHandshakeStart.Parser.ParseFrom(Read("cdsi.handshakestart"));
        byte[] evidence = start.Evidence.ToByteArray();
        evidence[offset < 0 ? evidence.Length - 1 : offset] ^= 0x40;
        Assert.ThrowsExactly<AttestationException>(() => SgxAttestation.Verify(evidence, start.Endorsement.Memory,
            measurement, Advisories("cdsi.advisories"), Time("cdsi.timestamp")));
    }

    internal static byte[] Read(string name)
    {
        using Stream stream = typeof(SgxAttestationTests).Assembly.GetManifestResourceStream($"Attest.Data.{name}")!;
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        return buffer.ToArray();
    }

    private static DateTimeOffset Time(string file) => DateTimeOffset.FromUnixTimeSeconds(BinaryPrimitives.ReadInt64BigEndian(Read(file)));

    private static string[] Advisories(string file) => Encoding.UTF8.GetString(Read(file)).Split('\n',
        StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
}
