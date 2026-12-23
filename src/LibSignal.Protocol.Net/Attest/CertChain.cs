// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/cert_chain.rs and rust/attest/src/expireable.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace LibSignal.Attest;

internal interface IExpireable
{
    bool ValidAt(DateTimeOffset time);
}

internal sealed class CertChain : IExpireable, IDisposable
{
    private readonly X509Certificate2[] certificates;

    private CertChain(X509Certificate2[] certificates)
    {
        this.certificates = certificates;
        if (certificates.Length == 0)
            throw new AttestationException("Empty attestation certificate chain.");

        int position = Array.FindLastIndex(certificates, c => IssuedBy(c, c));
        if (position < 0)
            throw new AttestationException("Attestation certificate chain is missing its root.");
        (certificates[position], certificates[^1]) = (certificates[^1], certificates[position]);
        for (int end = certificates.Length - 1; end > 0; end--)
        {
            X509Certificate2 issuer = certificates[end];
            position = Array.FindLastIndex(certificates, end - 1, end, c => IssuedBy(c, issuer));
            if (position < 0)
                throw new AttestationException("Invalid attestation certificate chain.");
            (certificates[position], certificates[end - 1]) = (certificates[end - 1], certificates[position]);
        }
    }

    internal X509Certificate2 Leaf => certificates[0];
    internal X509Certificate2 Root => certificates[^1];
    internal IReadOnlyList<X509Certificate2> Certificates => certificates;

    internal static CertChain FromPem(ReadOnlySpan<byte> bytes)
    {
        var parsed = new X509Certificate2Collection();
        try
        {
            parsed.ImportFromPem(Encoding.UTF8.GetString(bytes));
            return new CertChain(parsed.ToArray());
        }
        catch
        {
            foreach (X509Certificate2 certificate in parsed)
                certificate.Dispose();
            throw;
        }
    }

    internal void RequireIssuer(string commonName)
    {
        if (certificates.Length < 2 || GetCommonName(certificates[^2]) != commonName)
            throw new AttestationException($"Unexpected issuer in attestation certificate chain. Expected {commonName}.");
    }

    private static string? GetCommonName(X509Certificate2 certificate)
    {
        var reader = new AsnReader(certificate.SubjectName.RawData, AsnEncodingRules.DER);
        AsnReader name = reader.ReadSequence();
        while (name.HasData)
        {
            AsnReader attributes = name.ReadSetOf();
            while (attributes.HasData)
            {
                AsnReader attribute = attributes.ReadSequence();
                if (attribute.ReadObjectIdentifier() == "2.5.4.3")
                    return attribute.ReadCharacterString((UniversalTagNumber)attribute.PeekTag().TagValue);
            }
        }
        return null;
    }

    internal void Validate(X509Certificate2 trustedRoot, DateTimeOffset time)
    {
        if (!ValidAt(time))
            throw new AttestationException("Attestation certificate is outside its validity interval.");

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(trustedRoot);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = time.UtcDateTime;
        chain.ChainPolicy.ExtraStore.AddRange(certificates);
        if (!chain.Build(Leaf))
            throw new AttestationException($"Invalid attestation certificate chain ({string.Join(", ", chain.ChainStatus.Select(s => s.Status))}).");
        if (chain.ChainElements.Count != certificates.Length ||
            !chain.ChainElements.Select(e => e.Certificate).Zip(certificates, SameCertificate).All(same => same))
            throw new AttestationException("Verified attestation certificate path differs from the supplied chain.");
    }

    internal static bool SameCertificate(X509Certificate2 first, X509Certificate2 second) =>
        first.RawData.AsSpan().SequenceEqual(second.RawData);

    private static bool IssuedBy(X509Certificate2 certificate, X509Certificate2 issuer) =>
        certificate.IssuerName.RawData.AsSpan().SequenceEqual(issuer.SubjectName.RawData);

    /// <inheritdoc/>
    public bool ValidAt(DateTimeOffset time) => certificates.All(c =>
        c.NotBefore.ToUniversalTime() <= time.UtcDateTime && time.UtcDateTime <= c.NotAfter.ToUniversalTime());

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (X509Certificate2 certificate in certificates)
            certificate.Dispose();
    }
}
