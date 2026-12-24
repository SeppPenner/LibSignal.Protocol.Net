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
    [DataRow("wrong TCB signing key", false)]
    [DataRow("wrong QE signing key", false)]
    [DataRow("PCK signs TCB", false)]
    [DataRow("PCK signs QE", false)]
    [DataRow("swapped CRLs", false)]
    [DataRow("root absent", false)]
    public void CertificateRolesAndRevocation(string variant, bool accept) => VerifyFixture(variant, accept);

    /// <summary>Rejects collateral signed by the PCK when the supplied signer path includes unrelated certificates.</summary>
    [TestMethod]
    [DataRow("TCB extra before root")]
    [DataRow("TCB extra after root")]
    [DataRow("QE extra after root")]
    public void CollateralSignerPathMustMatchVerifiedPath(string variant) => VerifyFixture(variant, accept: false);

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
        Assert.IsTrue(CertChain.SameCertificate(issuer, chain.Certificates[1]));
        Assert.IsTrue(CertChain.SameCertificate(root, chain.Root));
        chain.Validate(root, Now);
        Assert.ThrowsExactly<AttestationException>(() => chain.Validate(issuer, Now));
        Assert.ThrowsExactly<AttestationException>(() => chain.Validate(root, Now.AddDays(7)));
        Assert.ThrowsExactly<AttestationException>(() => CertChain.FromPem(Pem([leaf, root])));
    }

    /// <summary>Orders a five-certificate chain and rejects a missing intermediate after trust validation.</summary>
    [TestMethod]
    public void SortsLongCertificateChain()
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa firstKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa secondKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa thirdKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = Issue("root", rootKey, 1, true);
        using X509Certificate2 first = Issue("first issuer", firstKey, 2, true, root);
        using X509Certificate2 second = Issue("second issuer", secondKey, 3, true, first);
        using X509Certificate2 third = Issue("third issuer", thirdKey, 4, true, second);
        using X509Certificate2 leaf = Issue("leaf", leafKey, 5, false, third);
        using var sorted = CertChain.FromPem(Pem([first, third, root, leaf, second]));
        CollectionAssert.AreEqual(new[] { leaf.Subject, third.Subject, second.Subject, first.Subject, root.Subject },
            sorted.Certificates.Select(certificate => certificate.Subject).ToArray());
        sorted.Validate(root, Now);
        using var shorter = CertChain.FromPem(Pem([third, second, first, root]));
        shorter.Validate(root, Now);
        Assert.ThrowsExactly<AttestationException>(() => CertChain.FromPem(Pem([third, second, root])));
    }

    /// <summary>Validates a root alone and a leaf issued directly by the root.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ShortCertificateChains(bool leafPresent)
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = Issue("root", rootKey, 1, true);
        using X509Certificate2 leaf = Issue("leaf", leafKey, 2, false, root);
        using CertChain chain = CertChain.FromPem(Pem(leafPresent ? [root, leaf] : [root]));
        Assert.IsTrue(CertChain.SameCertificate(root, chain.Root));
        Assert.IsTrue(CertChain.SameCertificate(leafPresent ? leaf : root, chain.Leaf));
        chain.Validate(root, Now);
    }

    /// <summary>Requires the supplied certificate path to contain exactly the verified certificates.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void RejectsSuperfluousCertificates(bool duplicateRoot)
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa otherRootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = Issue("root", rootKey, 1, true);
        using X509Certificate2 otherRoot = Issue("unrelated root", otherRootKey, 2, true);
        using X509Certificate2 leaf = Issue("leaf", leafKey, 3, false, root);
        using (CertChain valid = CertChain.FromPem(Pem([leaf, root])))
            valid.Validate(root, Now);
        if (duplicateRoot)
        {
            using CertChain longer = CertChain.FromPem(Pem([leaf, root, root]));
            var error = Assert.ThrowsExactly<AttestationException>(() => longer.Validate(root, Now));
            StringAssert.Contains(error.Message, "differs from the supplied chain");
        }
        else
            Assert.ThrowsExactly<AttestationException>(() => CertChain.FromPem(Pem([leaf, root, otherRoot])));
    }

    /// <summary>Checks the upstream signed quoting-enclave attribute mask vectors.</summary>
    [TestMethod]
    [DataRow(0x00, 0x00, 0xff, true)]
    [DataRow(0xff, 0x0f, 0x0f, true)]
    [DataRow(0x0f, 0x0a, 0x7a, true)]
    [DataRow(0x07, 0x05, 0xfd, true)]
    [DataRow(0x77, 0x55, 0xdd, true)]
    [DataRow(0xff, -1, -1, true)]
    [DataRow(0x00, 0xff, 0xff, false)]
    [DataRow(0x07, 0x0f, 0x0f, false)]
    [DataRow(0xf0, 0xb0, 0xc0, false)]
    [DataRow(0x07, 0x0a, 0x7a, false)]
    [DataRow(0xfd, -1, -1, false)]
    public void QuotingEnclaveAttributeMask(int mask, int expected, int actual, bool accepted)
    {
        byte[] report = new byte[384];
        Pattern(actual).CopyTo(report, 48);
        CheckQe(report, SampleQeIdentity() with { Attributes = Pattern(expected), AttributeMask = Pattern(mask) }, accepted);

        static byte[] Pattern(int value) => Enumerable.Range(0, 16).Select(index => (byte)(value < 0 ? index : value)).ToArray();
    }

    /// <summary>Checks the upstream miscellaneous-selection mask vectors.</summary>
    [TestMethod]
    [DataRow(0u, 0u, 0xffffffffu, true)]
    [DataRow(0x0123abcdu, 0x0123abcdu, 0xffffffffu, true)]
    [DataRow(0xffffffffu, 0x0123abcdu, 0x0123abcdu, true)]
    [DataRow(0x77770000u, 0x55550000u, 0xddddffffu, true)]
    [DataRow(0u, 1u, 0u, false)]
    [DataRow(0xccu, 0xffu, 0xffu, false)]
    [DataRow(0xffu, 0xddu, 0xffu, false)]
    [DataRow(0x070000ffu, 0xddu, 0x070000ddu, false)]
    public void QuotingEnclaveMiscMask(uint mask, uint expected, uint actual, bool accepted)
    {
        byte[] report = new byte[384];
        BinaryPrimitives.WriteUInt32LittleEndian(report.AsSpan(16), actual);
        byte[] maskBytes = new byte[4];
        byte[] expectedBytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(maskBytes, mask);
        BinaryPrimitives.WriteUInt32LittleEndian(expectedBytes, expected);
        CheckQe(report, SampleQeIdentity() with { MiscSelect = expectedBytes, MiscMask = maskBytes }, accepted);
    }

    /// <summary>Uses the first quoting-enclave security version level matched by the report.</summary>
    [TestMethod]
    [DataRow(5, 2, "OutOfDate", true)]
    [DataRow(1, 0, "OutOfDate", false)]
    [DataRow(3, 3, "Revoked", false)]
    [DataRow(3, 4, "Revoked", false)]
    public void QuotingEnclaveTcbLevel(int version, int olderVersion, string olderStatus, bool accepted)
    {
        byte[] report = new byte[384];
        BinaryPrimitives.WriteUInt16LittleEndian(report.AsSpan(258), (ushort)version);
        CheckQe(report, SampleQeIdentity() with { Levels = [new(4, "UpToDate"), new((ushort)olderVersion, olderStatus)] }, accepted);
    }

    /// <summary>Reads the recorded Open Enclave endorsements header and all signed fields.</summary>
    [TestMethod]
    public void RecordedEndorsementsHeader()
    {
        byte[] bytes = SgxAttestationTests.Read("dcap.endorsements");
        Assert.AreEqual(1u, BinaryPrimitives.ReadUInt32LittleEndian(bytes));
        Assert.AreEqual(2u, BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4)));
        using var endorsements = new SgxCollateral(bytes);
        Assert.IsNotEmpty(endorsements.Tcb.Levels);
        Assert.IsNotEmpty(endorsements.Qe.Levels);
        byte[] wrongHeader = (byte[])bytes.Clone();
        wrongHeader[0] = 2;
        Assert.ThrowsExactly<AttestationException>(() => new SgxCollateral(wrongHeader));
        wrongHeader[0] = 1;
        wrongHeader[4] = 1;
        Assert.ThrowsExactly<AttestationException>(() => new SgxCollateral(wrongHeader));
    }

    private static QeIdentity SampleQeIdentity() => new(Now.AddDays(1), 21, new byte[32], 0,
        new byte[4], new byte[4], new byte[16], new byte[16], [new(0, "UpToDate")]);

    private static void CheckQe(byte[] report, QeIdentity identity, bool accepted)
    {
        if (accepted)
            SgxAttestation.CheckQe(report, identity);
        else
            Assert.ThrowsExactly<AttestationException>(() => SgxAttestation.CheckQe(report, identity));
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
        bool pckSignsTcb = variant is "wrong TCB signing key" or "PCK signs TCB" or "TCB extra before root" or "TCB extra after root";
        bool pckSignsQe = variant is "wrong QE signing key" or "PCK signs QE" or "QE extra after root";
        byte[] tcbPath = variant == "PCK signs TCB" ? Pem([leaf, platform, root]) : Pem([tcb, root]);
        byte[] qePath = variant == "PCK signs QE" ? Pem([leaf, platform, root]) : Pem([qe, root]);
        bool extraCertificates = variant is "TCB extra before root" or "TCB extra after root" or "QE extra after root";
        if (extraCertificates)
        {
            byte[] alternatePath = BuildAlternateSignerPath(variant, root, platform, leaf);
            using var parsed = CertChain.FromPem(alternatePath);
            parsed.RequireIssuer("Intel SGX TCB Signing");
            Assert.IsTrue(CertChain.SameCertificate(leaf, parsed.Leaf));
            if (variant == "QE extra after root")
                qePath = alternatePath;
            else
                tcbPath = alternatePath;
        }
        byte[] endorsements = Layout([
            [1, 0, 0, 0], Signed("tcbInfo", Tcb(variant, next), pckSignsTcb ? leafKey : tcbKey), tcbPath,
            platformCrl, rootCrl, Pem([crlIssuer, root]),
            Signed("enclaveIdentity", Qe(variant, report, next), pckSignsQe ? leafKey : qeKey),
            qePath, "fixture"u8.ToArray(),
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
            var error = Assert.ThrowsExactly<AttestationException>(() =>
                SgxAttestation.Verify(evidence, endorsements, measurement, advisories, Now, pin, false));
            if (extraCertificates)
                Assert.AreEqual("Verified attestation certificate path differs from the supplied chain.", error.Message);
            if (variant is "PCK signs TCB" or "PCK signs QE")
                Assert.AreEqual("Unexpected issuer in attestation certificate chain. Expected Intel SGX TCB Signing.", error.Message);
        }
    }

    private static byte[] BuildAlternateSignerPath(string variant, X509Certificate2 root, X509Certificate2 platform,
        X509Certificate2 leaf)
    {
        using ECDsa otherRootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa otherIssuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa otherBranchKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2? otherRoot = variant == "QE extra after root"
            ? Issue("unrelated test root", otherRootKey, 7, true) : null;
        X509Certificate2 end = otherRoot ?? root;
        using X509Certificate2 otherIssuer = Issue("Intel SGX TCB Signing", otherIssuerKey, 8, true, end);
        using X509Certificate2 otherBranch = Issue("test root", otherBranchKey, 9, true, otherIssuer);
        return variant == "TCB extra before root"
            ? Pem([leaf, platform, otherBranch, otherIssuer, end])
            : Pem([leaf, platform, root, otherBranch, otherIssuer, end]);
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
