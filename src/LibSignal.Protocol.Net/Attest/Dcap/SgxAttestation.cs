// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/dcap.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Security.Certificates;

namespace LibSignal.Attest.Dcap;

/// <summary>Verifies SGX DCAP quotes and Open Enclave collateral pinned to Intel's attestation root.</summary>
public static class SgxAttestation
{
    private static readonly byte[] IntelRoot = Convert.FromHexString(
        "040BA9C4C0C0C86193A3FE23D6B02CDA10A8BBD4E88E48B4458561A36E705525F567918E2EDC88E40D860BD0CC4EE26AACC988E505A953558C453F6B0904AE7394");
    private static readonly byte[] IntelVendor = Convert.FromHexString("939A7233F79C4CA9940A0DB3957F0607");

    /// <summary>Verifies that a fresh, trusted, non-debug enclave matches the caller's measurement and advisory policy.</summary>
    public static IReadOnlyDictionary<string, byte[]> Verify(ReadOnlyMemory<byte> evidence, ReadOnlyMemory<byte> endorsements,
        ReadOnlySpan<byte> expectedMeasurement, IReadOnlyCollection<string> acceptedAdvisories, DateTimeOffset currentTime) =>
        Verify(evidence, endorsements, expectedMeasurement, acceptedAdvisories, currentTime, IntelRoot, false);

    internal static IReadOnlyDictionary<string, byte[]> Verify(ReadOnlyMemory<byte> evidence, ReadOnlyMemory<byte> endorsements,
        ReadOnlySpan<byte> expectedMeasurement, IReadOnlyCollection<string> acceptedAdvisories, DateTimeOffset currentTime,
        bool allowHistoricFixture) =>
        Verify(evidence, endorsements, expectedMeasurement, acceptedAdvisories, currentTime, IntelRoot, allowHistoricFixture);

    internal static IReadOnlyDictionary<string, byte[]> Verify(ReadOnlyMemory<byte> evidence, ReadOnlyMemory<byte> endorsements,
        ReadOnlySpan<byte> expectedMeasurement, IReadOnlyCollection<string> acceptedAdvisories, DateTimeOffset currentTime,
        ReadOnlySpan<byte> rootPoint, bool allowHistoricFixture)
    {
        ArgumentNullException.ThrowIfNull(acceptedAdvisories);
        try
        {
            using var quote = new SgxEvidence(evidence);
            using var collateral = new SgxCollateral(endorsements);
            if (!quote.ValidAt(currentTime))
                throw new AttestationException("SGX quote certificates are outside their validity interval.");
            collateral.Validate(quote.PckChain, rootPoint, currentTime, allowHistoricFixture);
            if (!quote.Vendor.SequenceEqual(IntelVendor))
                throw new AttestationException("Unexpected SGX quoting enclave vendor.");
            CheckQe(quote.QeReport, collateral.Qe);
            quote.VerifySignatures();
            CheckTcb(quote.PckExtension, collateral.Tcb, acceptedAdvisories);
            if (quote.IsDebug || !quote.EnclaveMeasurement.SequenceEqual(expectedMeasurement))
                throw new AttestationException("Unexpected or debug SGX enclave measurement.");
            return quote.Claims;
        }
        catch (Exception error) when (IsParsingOrCertificateError(error))
        {
            throw new AttestationException("Invalid SGX evidence or endorsements.", error);
        }
    }

    /// <summary>Reads expiry and issuance times for diagnostics from an SGX quote and its collateral.</summary>
    /// <remarks>Metrics extraction does not establish trust in the quote or collateral.</remarks>
    public static IReadOnlyDictionary<string, long> ExtractMetrics(ReadOnlyMemory<byte> evidence,
        ReadOnlyMemory<byte> endorsements)
    {
        try
        {
            using var quote = new SgxEvidence(evidence);
            using var collateral = new SgxCollateral(endorsements);
            X509Certificate2 pck = quote.PckChain.Leaf;
            X509Certificate2 signer = collateral.TcbChain.Leaf;
            X509Certificate2 root = collateral.TcbChain.Root;
            return new Dictionary<string, long>(StringComparer.Ordinal)
            {
                ["pck_not_before_ts"] = UnixTime(pck.NotBefore),
                ["pck_not_after_ts"] = UnixTime(pck.NotAfter),
                ["tcb_signer_not_before_ts"] = UnixTime(signer.NotBefore),
                ["tcb_signer_not_after_ts"] = UnixTime(signer.NotAfter),
                ["root_not_before_ts"] = UnixTime(root.NotBefore),
                ["root_not_after_ts"] = UnixTime(root.NotAfter),
                ["pck_crl_last_update_ts"] = UnixTime(collateral.PckCrl.ThisUpdate),
                ["pck_crl_next_update_ts"] = UnixTime(collateral.PckCrl.NextUpdate),
                ["root_crl_last_update_ts"] = UnixTime(collateral.RootCrl.ThisUpdate),
                ["root_crl_next_update_ts"] = UnixTime(collateral.RootCrl.NextUpdate),
                ["tcb_info_expiration_ts"] = collateral.Tcb.NextUpdate.ToUnixTimeSeconds(),
                ["qe_identity_expiration_ts"] = collateral.Qe.NextUpdate.ToUnixTimeSeconds(),
            };
        }
        catch (Exception error) when (IsParsingOrCertificateError(error))
        {
            throw new AttestationException("Invalid SGX data for metrics extraction.", error);
        }
    }

    private static long UnixTime(DateTime? time) =>
        time is { } value ? new DateTimeOffset(value.ToUniversalTime()).ToUnixTimeSeconds() : 0;

    internal static bool IsParsingOrCertificateError(Exception error) => error is not AttestationException &&
        error is CryptographicException or JsonException or AsnContentException or FormatException or ArgumentException or
            InvalidOperationException or KeyNotFoundException or IOException or CertificateException or
            GeneralSecurityException or PlatformNotSupportedException;

    internal static void CheckQe(ReadOnlySpan<byte> report, QeIdentity identity)
    {
        if (!report.Slice(128, 32).SequenceEqual(identity.Signer) ||
            BinaryPrimitives.ReadUInt16LittleEndian(report[256..]) != identity.Product ||
            !MaskMatches(report.Slice(16, 4), identity.MiscMask, identity.MiscSelect) ||
            !MaskMatches(report.Slice(48, 16), identity.AttributeMask, identity.Attributes))
            throw new AttestationException("SGX quoting enclave report does not match its signed identity.");

        ushort securityVersion = BinaryPrimitives.ReadUInt16LittleEndian(report[258..]);
        if (identity.Levels.FirstOrDefault(level => level.SecurityVersion <= securityVersion)?.Status != "UpToDate")
            throw new AttestationException("SGX quoting enclave security version is not up to date.");
    }

    private static bool MaskMatches(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> mask, ReadOnlySpan<byte> expected)
    {
        for (int i = 0; i < actual.Length; i++)
            if ((actual[i] & mask[i]) != expected[i])
                return false;
        return true;
    }

    private static void CheckTcb(SgxPckExtension extension, TcbInfo tcb, IReadOnlyCollection<string> acceptedAdvisories)
    {
        if (!extension.Fmspc.AsSpan().SequenceEqual(tcb.Fmspc) || !extension.PceId.AsSpan().SequenceEqual(tcb.PceId))
            throw new AttestationException("SGX PCK platform does not match the TCB information.");
        TcbLevel? level = tcb.Levels.FirstOrDefault(level => extension.PceSvn >= level.PceSvn &&
            extension.Components.Zip(level.Components, (pck, required) => pck >= required).All(meetsRequirement => meetsRequirement));
        if (level is null || (level.Status != "UpToDate" &&
            (level.Status != "SWHardeningNeeded" || !level.Advisories.All(acceptedAdvisories.Contains))))
            throw new AttestationException("SGX PCK platform has an unacceptable TCB level or advisory.");
    }
}
