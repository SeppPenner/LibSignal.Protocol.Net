// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/util/BlacklistingTrustManagerTest.kt
// and src/test/resources/emudhra-impacted-intermediates.json (Signal-Android v8.40.2).
// Port of rust/net/infra/src/certs.rs and rust/net/src/certs.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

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

    /// <summary>Checks each published blocked public key against its expected SHA-256 digest.</summary>
    [TestMethod]
    public void DistrustedKeysMatchHashes()
    {
        Assert.AreEqual(SignalNativeTrust.DistrustedHashes.Length, SignalNativeTrust.DistrustedSpkis.Length);
        for (int i = 0; i < SignalNativeTrust.DistrustedSpkis.Length; i++)
            CollectionAssert.AreEqual(SignalNativeTrust.DistrustedHashes[i], SHA256.HashData(SignalNativeTrust.DistrustedSpkis[i]));
    }

    /// <summary>Applies the Android issuer and serial denylist to system and custom trusted chains.</summary>
    [TestMethod]
    [DataRow("Open Whisper Systems", 4098, false)]
    [DataRow("Open Whisper Systems", 4099, true)]
    [DataRow("Unrelated Issuer", 4098, true)]
    public void AndroidBlockedIssuerSerial(string issuer, int serial, bool accepted)
    {
        using ECDsa authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa subjectKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ca = new CertificateRequest($"CN={issuer}", authorityKey, HashAlgorithmName.SHA256);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var root = ca.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
        var subject = new CertificateRequest("CN=localhost", subjectKey, HashAlgorithmName.SHA256);
        using var leaf = subject.Create(root, now.AddMinutes(-1), now.AddMinutes(10), [(byte)(serial >> 8), (byte)serial]);
        using var chain = NewChain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        Assert.IsTrue(chain.Build(leaf));
        Assert.HasCount(2, chain.ChainElements);

        var system = SignalTlsPolicy.SystemTrust.CreateOptions().RemoteCertificateValidationCallback!;
        Assert.AreEqual(accepted, system(this, leaf, chain, SslPolicyErrors.None));
        var pinned = SignalTlsPolicy.FromRoots([root.RawData]).CreateOptions();
        try
        {
            Assert.AreEqual(accepted, pinned.RemoteCertificateValidationCallback!(this, leaf, chain, SslPolicyErrors.None));
        }
        finally
        {
            foreach (var certificate in pinned.CertificateChainPolicy!.CustomTrustStore)
                certificate.Dispose();
        }
    }

    /// <summary>Checks exact and stable SHA-256 fingerprints over two separately established TLS connections.</summary>
    [TestMethod]
    public async Task OriginalConsistentCertificateHashes()
    {
        using var remote = new LocalSignalWebSocket();
        string expected = Convert.ToHexStringLower(SHA256.HashData(remote.Certificate.RawData));
        string[][] fingerprints = new string[2][];
        for (int i = 0; i < fingerprints.Length; i++)
        {
            int attempt = i;
            Task server = remote.RunTlsAsync((_, _) => Task.CompletedTask);
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, remote.Uri.Port, remote.Token);
            await using var ssl = new SslStream(client.GetStream());
            var options = remote.Trust.CreateOptions();
            try
            {
                options.TargetHost = "localhost";
                var validate = options.RemoteCertificateValidationCallback!;
                options.RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
                {
                    fingerprints[attempt] = SignalTlsPolicy.CertificateFingerprints(certificate, chain).ToArray();
                    return validate(sender, certificate, chain, errors);
                };
                await ssl.AuthenticateAsClientAsync(options, remote.Token);
                await server;
                CollectionAssert.AreEqual(new[] { expected }, fingerprints[i]);
            }
            finally
            {
                foreach (var certificate in options.CertificateChainPolicy!.CustomTrustStore)
                    certificate.Dispose();
            }
        }
        CollectionAssert.AreEqual(fingerprints[0], fingerprints[1]);
    }

    /// <summary>Recognizes a distrusted subject or signer by key and accepts an unrelated key with the same issuer name.</summary>
    [TestMethod]
    public void DistrustedSubjectAndSigner()
    {
        using ECDsa distrusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = distrusted.ExportSubjectPublicKeyInfo();
        byte[][] hashes = [SHA256.HashData(spki)];
        var keys = new Lazy<AsymmetricKeyParameter[]>(() => [PublicKeyFactory.CreateKey(spki)]);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var blockedIssuer = new CertificateRequest("CN=Test Issuer", distrusted, HashAlgorithmName.SHA256);
        var alternateIssuer = new CertificateRequest("CN=Test Issuer", other, HashAlgorithmName.SHA256);
        foreach (var request in new[] { blockedIssuer, alternateIssuer })
        {
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        }
        using var blockedRoot = blockedIssuer.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
        using var cleanRoot = alternateIssuer.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
        var leaf = new CertificateRequest("CN=localhost", other, HashAlgorithmName.SHA256);
        using var blockedLeaf = leaf.Create(blockedRoot, now.AddMinutes(-1), now.AddMinutes(10), new byte[] { 1 });
        using var cleanLeaf = leaf.Create(cleanRoot, now.AddMinutes(-1), now.AddMinutes(10), new byte[] { 2 });
        Assert.AreEqual(blockedLeaf.Issuer, cleanLeaf.Issuer);
        Assert.IsTrue(SignalNativeTrust.IsDistrusted(blockedLeaf, hashes, keys));
        Assert.IsTrue(SignalNativeTrust.IsDistrusted(blockedRoot, hashes, keys));
        Assert.IsFalse(SignalNativeTrust.IsDistrusted(cleanLeaf, hashes, keys));
        Assert.IsFalse(SignalNativeTrust.IsDistrusted(cleanRoot, hashes, keys));
    }

    /// <summary>Rejects a locally generated blocked signer with either the full chain or only its leaf.</summary>
    [TestMethod]
    public void RejectedIssuerCannotAuthorizeLeaf()
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa blockedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa subjectKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var root = Authority("CN=Fixture Root", rootKey).CreateSelfSigned(now.AddMinutes(-10), now.AddHours(1));
        using var authority = Authority("CN=Fixture Intermediate", blockedKey).Create(root, now.AddMinutes(-5),
            now.AddMinutes(40), [1]);
        using var issuer = authority.CopyWithPrivateKey(blockedKey);
        var subject = new CertificateRequest("CN=localhost", subjectKey, HashAlgorithmName.SHA256);
        using var leaf = subject.Create(issuer, now.AddMinutes(-1), now.AddMinutes(20), [2]);
        byte[] blocked = blockedKey.ExportSubjectPublicKeyInfo();
        byte[][] hashes = [SHA256.HashData(blocked)];
        var keys = new Lazy<AsymmetricKeyParameter[]>(() => [PublicKeyFactory.CreateKey(blocked)]);

        using var fullChain = NewChain();
        fullChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        fullChain.ChainPolicy.CustomTrustStore.Add(root);
        fullChain.ChainPolicy.ExtraStore.Add(issuer);
        Assert.IsTrue(fullChain.Build(leaf));
        Assert.HasCount(3, fullChain.ChainElements);
        Assert.IsFalse(SignalNativeTrust.ValidateChain(leaf, fullChain, SslPolicyErrors.None, hashes, keys));

        using var omittedIssuer = NewChain();
        omittedIssuer.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        omittedIssuer.ChainPolicy.CustomTrustStore.Add(root);
        Assert.IsFalse(omittedIssuer.Build(leaf));
        Assert.HasCount(1, omittedIssuer.ChainElements);
        Assert.IsFalse(SignalNativeTrust.ValidateChain(leaf, omittedIssuer, SslPolicyErrors.None, hashes, keys));

        static CertificateRequest Authority(string name, ECDsa key)
        {
            var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            return request;
        }
    }

    /// <summary>Rejects a localhost TLS handshake carrying only a leaf signed by a generated blocked issuer.</summary>
    [TestMethod]
    public async Task TlsRejectsLeafWithOmittedBlockedIssuer()
    {
        using ECDsa signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa subject = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var ca = new CertificateRequest("CN=Fixture Blocked CA", signer, HashAlgorithmName.SHA256);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var root = ca.CreateSelfSigned(now.AddMinutes(-10), now.AddHours(1));
        var request = new CertificateRequest("CN=localhost", subject, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        using var cert = request.Create(root, now.AddMinutes(-1), now.AddMinutes(30), [3]);
        using var withKey = cert.CopyWithPrivateKey(subject);
        using var leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
        byte[] blocked = signer.ExportSubjectPublicKeyInfo();
        byte[][] hashes = [SHA256.HashData(blocked)];
        var keys = new Lazy<AsymmetricKeyParameter[]>(() => [PublicKeyFactory.CreateKey(blocked)]);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        listener.Start();
        Task server = ServeAsync();
        using var client = new TcpClient(AddressFamily.InterNetworkV6);
        await client.ConnectAsync(IPAddress.IPv6Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, stop.Token);
        await using var ssl = new SslStream(client.GetStream());
        using var chainConfiguration = NewChain();
        bool inspected = false;
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost", CertificateChainPolicy = chainConfiguration.ChainPolicy,
            RemoteCertificateValidationCallback = (_, peer, chain, _) =>
            {
                Assert.IsNotNull(peer);
                CollectionAssert.AreEqual(leaf.RawData, peer.GetRawCertData());
                Assert.IsNotNull(chain);
                Assert.HasCount(1, chain.ChainElements);
                inspected = true;
                return SignalNativeTrust.ValidateChain(peer, chain, SslPolicyErrors.None, hashes, keys);
            },
        };
        await Assert.ThrowsExactlyAsync<AuthenticationException>(() => ssl.AuthenticateAsClientAsync(options, stop.Token));
        Assert.IsTrue(inspected);
        await server;

        async Task ServeAsync()
        {
            using var peer = await listener.AcceptTcpClientAsync(stop.Token);
            await using var stream = new SslStream(peer.GetStream());
            try
            {
                await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = leaf }, stop.Token);
            }
            catch (AuthenticationException)
            {
                // The client is expected to abort the handshake.
            }
            catch (IOException)
            {
                // A TLS transport can close while the peer is reporting the rejection.
            }
        }
    }

    /// <summary>Checks that retiring each Signal root leaves the other roots available.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public void SelectsSignalTrustRoots(bool expireEd25519, bool expireRsa)
    {
        var store = SignalTlsPolicy.SignalRoots(expireEd25519, expireRsa).CreateOptions().CertificateChainPolicy!.CustomTrustStore;
        try
        {
            var anchorNames = new[] { ("signal", !expireRsa), ("signal-ed25519", !expireEd25519), ("signal-mldsa-87", true) };
            Assert.HasCount(anchorNames.Count(root => root.Item2), store);
            foreach (var (name, included) in anchorNames)
            {
                using var root = typeof(SignalTlsPolicy).Assembly.GetManifestResourceStream($"Net.Certificates.{name}.cer")!;
                var bytes = new byte[root.Length];
                root.ReadExactly(bytes);
                Assert.AreEqual(included, store.Cast<X509Certificate2>().Any(cert => cert.RawData.AsSpan().SequenceEqual(bytes)), name);
            }
        }
        finally
        {
            foreach (var certificate in store)
                certificate.Dispose();
        }
    }

    /// <summary>Performs an HTTP exchange only when the localhost TLS server has the configured root.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task TlsRootVerification(bool trusted)
    {
        using var server = new LocalSignalWebSocket();
        using var otherRoot = new LocalSignalWebSocket();
        var policy = trusted ? server.Trust : otherRoot.Trust;
        using var client = new HttpClient(new SocketsHttpHandler { SslOptions = policy.CreateOptions(), UseProxy = false });
        Uri endpoint = new UriBuilder(server.Uri) { Scheme = "https", Path = "/trust" }.Uri;
        bool reachedHttp = false;
        Task exchange = RunServerAsync();
        if (trusted)
            Assert.AreEqual("ready", await client.GetStringAsync(endpoint, server.Token));
        else
        {
            var failure = await Assert.ThrowsExactlyAsync<HttpRequestException>(() => client.GetStringAsync(endpoint, server.Token));
            Assert.AreEqual(HttpRequestError.SecureConnectionError, failure.HttpRequestError);
            Assert.IsInstanceOfType<System.Security.Authentication.AuthenticationException>(failure.InnerException);
        }
        await exchange;
        Assert.AreEqual(trusted, reachedHttp);

        async Task RunServerAsync()
        {
            try
            {
                await server.RunAsync(async (ssl, request, token) =>
                {
                    reachedHttp = true;
                    StringAssert.StartsWith(request, "GET /trust HTTP/1.1\r\n");
                    await ssl.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready"u8.ToArray(), token);
                });
            }
            catch (Exception error) when (!trusted && !reachedHttp &&
                error is IOException or System.Security.Authentication.AuthenticationException)
            {
                // The client aborts during or immediately after the TLS handshake.
            }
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
