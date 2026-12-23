// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/dcap.rs, rust/attest/src/dcap/fakes.rs and rust/attest/src/cert_chain.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using LibSignal.Attest;
using LibSignal.Attest.Dcap;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Attest;

/// <summary>Exercises DCAP collateral and trust checks with locally issued test certificates.</summary>
[TestClass]
public sealed class SgxCollateralTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1676490000);

    /// <summary>Validates an intact synthetic attestation and checks issuer roles and revocations.</summary>
    [TestMethod]
    [DataRow("valid", true)]
    [DataRow("revoke other PCK", true)]
    [DataRow("revoke other root", true)]
    [DataRow("revoke PCK", false)]
    [DataRow("revoke TCB signer", false)]
    [DataRow("revoke QE signer", false)]
    [DataRow("revoke platform CA", false)]
    [DataRow("wrong PCK issuer", false)]
    [DataRow("wrong CRL issuer", false)]
    [DataRow("wrong TCB issuer", false)]
    [DataRow("wrong QE issuer", false)]
    [DataRow("swapped CRLs", false)]
    [DataRow("root absent", false)]
    public void CertificateRolesAndRevocation(string variant, bool accept) => VerifyFixture(variant, accept);

    /// <summary>Checks report identity, TCB selection, hardware IDs, advisory policy and freshness.</summary>
    [TestMethod]
    [DataRow("TCB v2", true)]
    [DataRow("debug", false)]
    [DataRow("vendor", false)]
    [DataRow("QE signer", false)]
    [DataRow("QE attributes", false)]
    [DataRow("QE miscselect", false)]
    [DataRow("QE product", false)]
    [DataRow("QE type", false)]
    [DataRow("QE minimum", false)]
    [DataRow("TCB minimum", false)]
    [DataRow("QE revoked", false)]
    [DataRow("QE outdated", false)]
    [DataRow("QE no matching level", false)]
    [DataRow("FMSPC", false)]
    [DataRow("PCE ID", false)]
    [DataRow("no TCB match", false)]
    [DataRow("revoked TCB", false)]
    [DataRow("unaccepted advisory", false)]
    [DataRow("accepted advisory", true)]
    [DataRow("expired TCB", false)]
    [DataRow("expired QE", false)]
    [DataRow("expired CRL", false)]
    public void AttestationPolicy(string variant, bool accept) => VerifyFixture(variant, accept);

    /// <summary>Orders and checks a presented certificate path independent of its PEM order.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public void SortCertificateChain(int order)
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = Issue("root", rootKey, 1, true);
        using X509Certificate2 issuer = Issue("issuer", issuerKey, 2, true, root);
        using X509Certificate2 leaf = Issue("leaf", leafKey, 3, false, issuer);
        X509Certificate2[] provided = order switch
        {
            0 => [leaf, issuer, root],
            1 => [root, issuer, leaf],
            _ => [issuer, root, leaf],
        };
        using CertChain chain = CertChain.FromPem(Pem(provided));
        Assert.IsTrue(CertChain.SameCertificate(leaf, chain.Leaf));
        Assert.IsTrue(CertChain.SameCertificate(root, chain.Root));
        chain.Validate(root, Now);
        Assert.ThrowsExactly<AttestationException>(() => chain.Validate(issuer, Now));
        Assert.ThrowsExactly<AttestationException>(() => chain.Validate(root, Now.AddDays(7)));
        Assert.ThrowsExactly<AttestationException>(() => CertChain.FromPem(Pem([leaf, root])));
    }

    private static void VerifyFixture(string variant, bool accept)
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa platformKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa tcbKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa qeKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = Issue("test root", rootKey, 1, true);
        using X509Certificate2 platform = Issue(variant == "wrong PCK issuer" ? "Alternate platform CA" : "Intel SGX PCK Platform CA",
            platformKey, 2, true, root);
        using X509Certificate2? alternateIssuer = variant == "wrong CRL issuer"
            ? Issue("Alternate platform CA", platformKey, 6, true, root)
            : null;
        X509Certificate2 crlIssuer = alternateIssuer ?? platform;
        using X509Certificate2 leaf = Issue("PCK test leaf", leafKey, 3, false, platform,
            new X509Extension(SgxPckExtension.Oid, SgxAttestationTests.Read("sgx_x509_extension.der"), false));
        using X509Certificate2 tcb = Issue(variant == "wrong TCB issuer" ? "Alternate TCB signer" : "Intel SGX TCB Signing",
            tcbKey, 4, false, root);
        using X509Certificate2 qe = Issue(variant == "wrong QE issuer" ? "Alternate QE signer" : "Intel SGX TCB Signing",
            qeKey, 5, false, root);

        byte[] source = SgxAttestationTests.Read("dcap.evidence");
        int oldSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(source.AsSpan(432));
        int authSize = BinaryPrimitives.ReadUInt16LittleEndian(source.AsSpan(436 + 576));
        int supportSize = 578 + authSize + 6;
        byte[] pem = variant == "root absent" ? Pem([leaf, platform]) : Pem([leaf, platform, root]);
        byte[] evidence = [.. source.AsSpan(0, 436 + supportSize), .. pem, .. source.AsSpan(436 + oldSize)];
        BinaryPrimitives.WriteUInt32LittleEndian(evidence.AsSpan(432), (uint)(supportSize + pem.Length));
        BinaryPrimitives.WriteUInt32LittleEndian(evidence.AsSpan(436 + supportSize - 4), (uint)pem.Length);
        Span<byte> report = evidence.AsSpan(436 + 128, 384);
        if (variant == "debug")
            evidence[48 + 48] |= 2;
        if (variant == "vendor")
            evidence[12] ^= 1;
        ECPoint point = signingKey.ExportParameters(false).Q;
        point.X!.CopyTo(evidence, 436 + 64);
        point.Y!.CopyTo(evidence, 436 + 96);
        SHA256.HashData([.. point.X, .. point.Y, .. source.AsSpan(436 + 578, authSize)], report[320..352]);
        evidence.AsSpan(48 + 320, 64).Clear();
        SHA256.HashData(evidence.AsSpan(436 + supportSize + pem.Length), evidence.AsSpan(48 + 320, 32));
        signingKey.SignData(evidence.AsSpan(0, 432), evidence.AsSpan(436, 64), HashAlgorithmName.SHA256);
        leafKey.SignData(report, evidence.AsSpan(436 + 512, 64), HashAlgorithmName.SHA256);

        DateTimeOffset next = Now.AddDays(1);
        byte[] platformCrl = Crl(crlIssuer, variant == "expired CRL" ? Now : next, variant switch
        {
            "revoke PCK" => 3,
            "revoke other PCK" => 12,
            _ => 0,
        });
        byte[] rootCrl = Crl(root, next, variant switch
        {
            "revoke platform CA" => 2,
            "revoke TCB signer" => 4,
            "revoke QE signer" => 5,
            "revoke other root" => 12,
            _ => 0,
        });
        if (variant == "swapped CRLs")
            (platformCrl, rootCrl) = (rootCrl, platformCrl);
        byte[] endorsements = Layout([
            [1, 0, 0, 0], Signed("tcbInfo", Tcb(variant, next), tcbKey), Pem([tcb, root]),
            platformCrl, rootCrl, Pem([crlIssuer, root]), Signed("enclaveIdentity", Qe(variant, report, next), qeKey),
            Pem([qe, root]), "fixture"u8.ToArray(),
        ]);
        byte[] pin = root.PublicKey.EncodedKeyValue.RawData;
        byte[] measurement = evidence.AsSpan(48 + 64, 32).ToArray();
        string[] advisories = variant == "accepted advisory" ? ["INTEL-SA-1234"] : [];
        if (accept)
        {
            var claims = SgxAttestation.Verify(evidence, endorsements, measurement, advisories, Now, pin, false);
            Assert.IsTrue(claims.ContainsKey("pk"));
            Assert.ThrowsExactly<AttestationException>(() => SgxAttestation.Verify(evidence, endorsements, measurement, advisories, Now));
        }
        else
        {
            Assert.ThrowsExactly<AttestationException>(() =>
                SgxAttestation.Verify(evidence, endorsements, measurement, advisories, Now, pin, false));
        }
    }

    private static JsonObject Tcb(string variant, DateTimeOffset expiry)
    {
        var tcb = new JsonObject { ["pcesvn"] = variant == "no TCB match" ? 65535 : 0 };
        if (variant == "TCB v2")
        {
            for (int i = 1; i <= 16; i++)
                tcb[$"sgxtcbcomp{i:00}svn"] = 0;
        }
        else
        {
            tcb["sgxtcbcomponents"] = new JsonArray(Enumerable.Range(0, 16)
                .Select(_ => new JsonObject { ["svn"] = 0 }).ToArray<JsonNode>());
        }
        var level = new JsonObject
        {
            ["tcb"] = tcb,
            ["tcbDate"] = Now,
            ["tcbStatus"] = variant switch
            {
                "revoked TCB" => "Revoked",
                "accepted advisory" or "unaccepted advisory" => "SWHardeningNeeded",
                _ => "UpToDate",
            },
            ["advisoryIDs"] = new JsonArray("INTEL-SA-1234"),
        };
        SgxPckExtension extension = SgxPckExtension.Parse(SgxAttestationTests.Read("sgx_x509_extension.der"));
        return new JsonObject
        {
            ["version"] = variant == "TCB v2" ? 2 : 3,
            ["tcbType"] = 0,
            ["issueDate"] = Now,
            ["nextUpdate"] = variant == "expired TCB" ? Now.AddSeconds(-1) : expiry,
            ["pceId"] = variant == "PCE ID" ? "FFFF" : Convert.ToHexString(extension.PceId),
            ["fmspc"] = variant == "FMSPC" ? "FFFFFFFFFFFF" : Convert.ToHexString(extension.Fmspc),
            ["tcbLevels"] = new JsonArray(level),
            ["tcbEvaluationDataNumber"] = variant == "TCB minimum" ? 20 : 21,
        };
    }

    private static JsonObject Qe(string variant, ReadOnlySpan<byte> report, DateTimeOffset expiry) => new()
    {
        ["version"] = 2,
        ["id"] = variant == "QE type" ? "QVE" : "QE",
        ["issueDate"] = Now,
        ["nextUpdate"] = variant == "expired QE" ? Now.AddSeconds(-1) : expiry,
        ["tcbEvaluationDataNumber"] = variant == "QE minimum" ? 20 : 21,
        ["miscselect"] = variant == "QE miscselect" ? "FFFFFFFF" : Convert.ToHexString(report.Slice(16, 4)),
        ["miscselectMask"] = "FFFFFFFF",
        ["attributes"] = variant == "QE attributes" ? new string('F', 32) : Convert.ToHexString(report.Slice(48, 16)),
        ["attributesMask"] = new string('F', 32),
        ["mrsigner"] = variant == "QE signer" ? new string('F', 64) : Convert.ToHexString(report.Slice(128, 32)),
        ["isvprodid"] = variant == "QE product" ? 65535 : BinaryPrimitives.ReadUInt16LittleEndian(report[256..]),
        ["tcbLevels"] = new JsonArray(new JsonObject
        {
            ["tcb"] = new JsonObject { ["isvsvn"] = variant == "QE no matching level" ? 65535 : 0 },
            ["tcbDate"] = Now,
            ["tcbStatus"] = variant switch { "QE revoked" => "Revoked", "QE outdated" => "OutOfDate", _ => "UpToDate" },
        }),
    };

    private static X509Certificate2 Issue(string name, ECDsa key, byte serial, bool ca,
        X509Certificate2? issuer = null, X509Extension? extension = null)
    {
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(ca
            ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign : X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        if (issuer is not null)
            request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        if (extension is not null)
            request.CertificateExtensions.Add(extension);
        if (issuer is null)
            return request.CreateSelfSigned(Now.AddDays(-3), Now.AddDays(3));
        using X509Certificate2 signed = request.Create(issuer, Now.AddDays(-2), Now.AddDays(2), [serial]);
        return signed.CopyWithPrivateKey(key);
    }

    private static byte[] Crl(X509Certificate2 issuer, DateTimeOffset next, byte revoke)
    {
        var builder = new CertificateRevocationListBuilder();
        if (revoke != 0)
            builder.AddEntry([revoke], Now.AddDays(-1));
        return builder.Build(issuer, 1, next, HashAlgorithmName.SHA256, null, Now.AddDays(-1));
    }

    private static byte[] Pem(X509Certificate2[] certificates) => Encoding.ASCII.GetBytes(
        string.Join('\n', certificates.Select(c => c.ExportCertificatePem())) + "\n");

    private static byte[] Signed(string name, JsonObject doc, ECDsa signer)
    {
        string body = doc.ToJsonString();
        byte[] signature = signer.SignData(Encoding.UTF8.GetBytes(body), HashAlgorithmName.SHA256);
        return Encoding.UTF8.GetBytes($"{{\"{name}\":{body},\"signature\":\"{Convert.ToHexString(signature)}\"}}");
    }

    private static byte[] Layout(byte[][] fields)
    {
        int header = 16 + fields.Length * 4;
        byte[] output = new byte[header + fields.Sum(field => field.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(output, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(4), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(8), (uint)(output.Length - 16));
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(12), (uint)fields.Length);
        int offset = 0;
        for (int i = 0; i < fields.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(16 + i * 4), (uint)offset);
            fields[i].CopyTo(output, header + offset);
            offset += fields[i].Length;
        }
        return output;
    }
}
