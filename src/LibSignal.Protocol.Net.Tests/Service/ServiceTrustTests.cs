// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/util/BlacklistingTrustManagerTest.kt
// and src/test/resources/emudhra-impacted-intermediates.json (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the platform trust callback with the Android list of distrusted intermediates.</summary>
[TestClass]
public sealed class ServiceTrustTests
{
    /// <summary>Rejects all impacted certificates even when platform validation reports success.</summary>
    [TestMethod]
    public void DistrustedIntermediates()
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Service", "Resources", "emudhra-impacted-intermediates.json");
        using var data = JsonDocument.Parse(File.ReadAllBytes(path));
        Assert.AreEqual(16, data.RootElement.GetArrayLength());
        string[] published = data.RootElement.EnumerateArray().Select(entry => entry.GetProperty("spki_sha256").GetString()!)
            .Distinct(StringComparer.Ordinal).ToArray();
        CollectionAssert.AreEquivalent(published, SignalNativeTrust.DistrustedHashes.Select(Convert.ToHexString).ToArray());

        var check = SignalTlsPolicy.SystemTrust.CreateOptions().RemoteCertificateValidationCallback!;
        foreach (var entry in data.RootElement.EnumerateArray())
        {
            using var certificate = X509Certificate2.CreateFromPem(entry.GetProperty("pem").GetString()!);
            Assert.AreEqual(entry.GetProperty("spki_sha256").GetString(),
                Convert.ToHexString(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo())));
            using var chain = NewChain();
            _ = chain.Build(certificate);
            Assert.IsGreaterThan(0, chain.ChainElements.Count);
            Assert.IsFalse(check(this, certificate, chain, SslPolicyErrors.None), certificate.Subject);
        }
    }

    /// <summary>Accepts an unrelated trusted certificate and preserves the platform's trust decision.</summary>
    [TestMethod]
    public void PlatformTrustIsPreserved()
    {
        using var fake = new LocalSignalWebSocket();
        using var chain = NewChain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(fake.Certificate);
        Assert.IsTrue(chain.Build(fake.Certificate));
        var check = SignalTlsPolicy.SystemTrust.CreateOptions().RemoteCertificateValidationCallback!;
        Assert.IsTrue(check(this, fake.Certificate, chain, SslPolicyErrors.None));
        Assert.IsFalse(check(this, fake.Certificate, chain, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    private static X509Chain NewChain() => new()
    {
        ChainPolicy = new X509ChainPolicy
        {
            DisableCertificateDownloads = true,
            RevocationMode = X509RevocationMode.NoCheck
        }
    };
}
