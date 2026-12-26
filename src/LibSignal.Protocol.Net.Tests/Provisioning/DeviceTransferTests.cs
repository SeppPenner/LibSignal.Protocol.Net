// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/device-transfer/tests/tests.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using LibSignal.DeviceTransfer;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Provisioning;

/// <summary>Checks transfer key encoding, validity and certificate self-signature.</summary>
[TestClass]
public sealed class DeviceTransferTests
{
    /// <summary>Verifies the DER certificate with the public part of the transfer key.</summary>
    [TestMethod]
    [DataRow(DeviceTransferKeyFormat.Pkcs8)]
    [DataRow(DeviceTransferKeyFormat.KeySpecific)]
    public void GenerateAndParse(DeviceTransferKeyFormat format)
    {
        const int bits = 4096;
        var now = DateTimeOffset.FromUnixTimeSeconds(1798020000);
        byte[] key = DeviceTransferCertificates.CreateRsaPrivateKey(bits, format);
        byte[] der = DeviceTransferCertificates.CreateSelfSignedCertificate(key, "test", 10, now);
        using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
        using RSA publicKey = certificate.GetRSAPublicKey()!;
        using RSA privateKey = RSA.Create();
        int read;
        if (format == DeviceTransferKeyFormat.Pkcs8)
            privateKey.ImportPkcs8PrivateKey(key, out read);
        else
            privateKey.ImportRSAPrivateKey(key, out read);
        Assert.AreEqual(key.Length, read);
        Assert.AreEqual(bits, privateKey.KeySize);
        CollectionAssert.AreEqual(privateKey.ExportSubjectPublicKeyInfo(), publicKey.ExportSubjectPublicKeyInfo());

        var reader = new AsnReader(der, AsnEncodingRules.DER);
        AsnReader outer = reader.ReadSequence();
        ReadOnlyMemory<byte> signedBytes = outer.ReadEncodedValue();
        AsnReader algorithm = outer.ReadSequence();
        Assert.AreEqual("1.2.840.113549.1.1.11", algorithm.ReadObjectIdentifier());
        algorithm.ReadNull();
        algorithm.ThrowIfNotEmpty();
        byte[] signature = outer.ReadBitString(out int unusedBits);
        Assert.AreEqual(0, unusedBits);
        Assert.IsTrue(publicKey.VerifyData(signedBytes.Span, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        outer.ThrowIfNotEmpty();
        reader.ThrowIfNotEmpty();

        Assert.AreEqual(1, certificate.Version);
        CollectionAssert.AreEqual(certificate.SubjectName.RawData, certificate.IssuerName.RawData);
        var subject = new AsnReader(certificate.SubjectName.RawData, AsnEncodingRules.DER);
        AsnReader name = subject.ReadSequence();
        foreach (var (oid, value) in new[] { ("2.5.4.3", "test"), ("2.5.4.10", "Signal Foundation"),
            ("2.5.4.11", "Device Transfer") })
        {
            AsnReader set = name.ReadSetOf();
            AsnReader attribute = set.ReadSequence();
            Assert.AreEqual(oid, attribute.ReadObjectIdentifier());
            Assert.AreEqual(value, attribute.ReadCharacterString(UniversalTagNumber.UTF8String));
            attribute.ThrowIfNotEmpty();
            set.ThrowIfNotEmpty();
        }
        name.ThrowIfNotEmpty();
        subject.ThrowIfNotEmpty();
        Assert.AreEqual(now.AddDays(-1).UtcDateTime, certificate.NotBefore.ToUniversalTime());
        Assert.AreEqual(now.AddDays(10).UtcDateTime, certificate.NotAfter.ToUniversalTime());
    }
}
