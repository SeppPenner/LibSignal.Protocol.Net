// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/certs.rs and rust/net/infra/src/certs.rs (libsignal v0.110.0).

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
    private readonly byte[][] roots;
    private readonly SslProtocols protocols;

    private SignalTlsPolicy(byte[][] roots, SslProtocols protocols)
    {
        this.roots = roots;
        this.protocols = protocols;
    }

    /// <summary>Uses the upstream Signal certificate roots and requires TLS 1.3.</summary>
    public static SignalTlsPolicy SignalRoots(bool expireEd25519 = false, bool expireRsa = false)
    {
        List<byte[]> certificates = [];
        if (!expireRsa)
            certificates.Add(ReadRoot("signal"));
        if (!expireEd25519)
            certificates.Add(ReadRoot("signal-ed25519"));
        certificates.Add(ReadRoot("signal-mldsa-87"));
        return new SignalTlsPolicy(certificates.ToArray(), SslProtocols.Tls13);
    }

    /// <summary>Uses the system's certificate trust anchors and TLS defaults.</summary>
    public static SignalTlsPolicy SystemTrust { get; } = new([], SslProtocols.None);

    internal static SignalTlsPolicy DnsTrust { get; } = new([], SslProtocols.Tls12 | SslProtocols.Tls13);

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
        new[] { "GIAG2", "GSR2", "GSR4", "GTSR1", "GTSR2", "GTSR3", "GTSR4" }.Select(ReadRoot).ToArray(),
        SslProtocols.Tls12 | SslProtocols.Tls13);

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
        var options = new SslClientAuthenticationOptions { EnabledSslProtocols = protocols };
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
        }
        return options;
    }
}
