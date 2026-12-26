// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/certs.rs and rust/net/infra/src/{certs,tcp_ssl}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace LibSignal.Net;

/// <summary>Defines the trust anchors for a Signal TLS connection.</summary>
public sealed class SignalTlsPolicy
{
    private static readonly TlsCipherSuite[] Tls13Suites =
    [
        TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    ];

    // The pinned boring crate applies the BoringSSL default list with PSK and obsolete ciphers excluded.
    private static readonly TlsCipherSuite[] Tls12Suites =
    [
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
    ];

    private readonly byte[][] roots;
    private readonly SslProtocols protocols;
    private readonly TlsCipherSuite[]? cipherSuites;

    internal SignalTlsPolicy(byte[][] roots, SslProtocols protocols, TlsCipherSuite[]? cipherSuites = null)
    {
        this.roots = roots;
        this.protocols = protocols;
        this.cipherSuites = cipherSuites;
    }

    /// <summary>Uses the upstream Signal certificate roots and requires TLS 1.3.</summary>
    public static SignalTlsPolicy SignalRoots(bool expireEd25519 = false, bool expireRsa = false) =>
        SignalRoots(expireEd25519, expireRsa, enforceMinimumTls: true);

    /// <summary>Uses the upstream Signal certificate roots with the selected minimum TLS version.</summary>
    public static SignalTlsPolicy SignalRoots(bool expireEd25519, bool expireRsa, bool enforceMinimumTls)
    {
        List<byte[]> certificates = [];
        if (!expireRsa)
            certificates.Add(ReadRoot("signal"));
        if (!expireEd25519)
            certificates.Add(ReadRoot("signal-ed25519"));
        certificates.Add(ReadRoot("signal-mldsa-87"));
        return new SignalTlsPolicy(certificates.ToArray(),
            enforceMinimumTls ? SslProtocols.Tls13 : SslProtocols.Tls12 | SslProtocols.Tls13);
    }

    /// <summary>Uses the system's certificate trust anchors and allows TLS 1.2 and TLS 1.3.</summary>
    public static SignalTlsPolicy SystemTrust { get; } = new([], SslProtocols.Tls12 | SslProtocols.Tls13);

    /// <summary>Restricts trust to the supplied DER certificates and requires TLS 1.3.</summary>
    public static SignalTlsPolicy FromRoots(IEnumerable<ReadOnlyMemory<byte>> certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        byte[][] roots = certificates.Select(certificate => certificate.ToArray()).ToArray();
        if (roots.Length == 0)
            throw new ArgumentException("Supply at least one certificate.", nameof(certificates));
        foreach (byte[] root in roots)
            using (X509CertificateLoader.LoadCertificate(root)) { }

        return new SignalTlsPolicy(roots, SslProtocols.Tls13);
    }

    /// <summary>Uses the upstream Google reflector trust anchors and allows TLS 1.2 and TLS 1.3.</summary>
    public static SignalTlsPolicy GoogleReflectorRoots { get; } = new(
        ReadGoogleRoots(),
        SslProtocols.Tls12 | SslProtocols.Tls13);

    internal static byte[][] ReadGoogleRoots() =>
        new[] { "GIAG2", "GSR2", "GSR4", "GTSR1", "GTSR2", "GTSR3", "GTSR4" }.Select(ReadRoot).ToArray();

    private static byte[] ReadRoot(string name)
    {
        using var root = typeof(SignalTlsPolicy).Assembly.GetManifestResourceStream($"Net.Certificates.{name}.cer")
            ?? throw new InvalidOperationException("The bundled TLS root is missing.");
        byte[] der = new byte[root.Length];
        root.ReadExactly(der);
        return der;
    }

    internal SslClientAuthenticationOptions CreateOptions()
    {
        var options = new SslClientAuthenticationOptions { EnabledSslProtocols = protocols, AllowRenegotiation = false };
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            options.CipherSuitesPolicy = new CipherSuitesPolicy(cipherSuites ?? (protocols.HasFlag(SslProtocols.Tls12)
                ? [.. Tls13Suites, .. Tls12Suites] : Tls13Suites));
        if (roots.Length == 0)
        {
            options.RemoteCertificateValidationCallback = SignalNativeTrust.Validate;
        }
        else
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true,
            };
            policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            foreach (byte[] root in roots)
                policy.CustomTrustStore.Add(X509CertificateLoader.LoadCertificate(root));
            options.CertificateChainPolicy = policy;
            options.RemoteCertificateValidationCallback = ValidatePinned;
        }
        return options;
    }

    private bool ValidatePinned(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) =>
        chain is { ChainElements.Count: > 0 } &&
        roots.Any(root => chain.ChainElements[^1].Certificate.RawData.AsSpan().SequenceEqual(root)) &&
        SignalNativeTrust.Validate(sender, certificate, chain, errors);

    internal static IReadOnlyList<string> CertificateFingerprints(X509Certificate? certificate, X509Chain? chain)
    {
        if (chain is { ChainElements.Count: > 0 })
            return Array.AsReadOnly(chain.ChainElements.Cast<X509ChainElement>()
                .Select(element => Fingerprint(element.Certificate)).ToArray());
        return certificate is null ? [] : Array.AsReadOnly(new[] { Fingerprint(certificate) });

        static string Fingerprint(X509Certificate value) => Convert.ToHexStringLower(SHA256.HashData(value.GetRawCertData()));
    }

    internal static void ValidateNegotiatedCipher(SslStream tls)
    {
        if (!IsAllowedCipher(tls.SslProtocol, tls.NegotiatedCipherSuite))
            throw new AuthenticationException("The negotiated TLS cipher suite is not in the upstream configuration.");
    }

    internal static bool IsAllowedCipher(SslProtocols protocol, TlsCipherSuite suite) => protocol switch
    {
        SslProtocols.Tls13 => Array.IndexOf(Tls13Suites, suite) >= 0,
        SslProtocols.Tls12 => Array.IndexOf(Tls12Suites, suite) >= 0,
        _ => false,
    };
}
