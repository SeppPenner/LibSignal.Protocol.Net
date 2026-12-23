// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/dcap/endorsements.rs and rust/attest/src/dcap/revocation_list.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using BcCertificate = Org.BouncyCastle.X509.X509Certificate;

namespace LibSignal.Attest.Dcap;

internal sealed class SgxCollateral : IDisposable
{
    internal const ushort MinimumEvaluationNumber = 21;
    private const int FieldCount = 9;
    private readonly List<CertChain> chains = [];

    internal SgxCollateral(ReadOnlyMemory<byte> bytes)
    {
        ReadOnlyMemory<byte>[] fields = ReadFields(bytes);
        if (fields[0].Length != 4 || BinaryPrimitives.ReadUInt32LittleEndian(fields[0].Span) != 1)
            throw new AttestationException("Unsupported SGX endorsement fields.");
        _ = new UTF8Encoding(false, true).GetString(TrimTerminator(fields[8]).Span);

        try
        {
            TcbChain = AddChain(fields[2]);
            PckCrlChain = AddChain(fields[5]);
            QeChain = AddChain(fields[7]);
            PckCrl = ParseCrl(fields[3]);
            RootCrl = ParseCrl(fields[4]);
            using JsonDocument tcb = ParseSignedJson(fields[1], "tcbInfo", TcbChain.Leaf);
            Tcb = ParseTcbInfo(tcb.RootElement.GetProperty("tcbInfo"));
            using JsonDocument qe = ParseSignedJson(fields[6], "enclaveIdentity", QeChain.Leaf);
            Qe = ParseQe(qe.RootElement.GetProperty("enclaveIdentity"));
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    internal CertChain TcbChain { get; }
    internal CertChain PckCrlChain { get; }
    internal CertChain QeChain { get; }
    internal X509Crl PckCrl { get; }
    internal X509Crl RootCrl { get; }
    internal TcbInfo Tcb { get; }
    internal QeIdentity Qe { get; }

    internal void Validate(CertChain pck, ReadOnlySpan<byte> rootPoint, DateTimeOffset now, bool allowHistoricFixture)
    {
        if (now > Tcb.NextUpdate || now > Qe.NextUpdate ||
            !ValidEvaluationNumber(Tcb.EvaluationNumber) || !ValidEvaluationNumber(Qe.EvaluationNumber))
            throw new AttestationException("SGX collateral is expired or has an outdated evaluation number.");

        X509Certificate2 root = TcbChain.Root;
        using ECDsa? rootKey = root.GetECDsaPublicKey();
        if (!root.PublicKey.EncodedKeyValue.RawData.AsSpan().SequenceEqual(rootPoint) ||
            rootKey?.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new AttestationException("The SGX root key does not match Intel's pinned key.");
        BcCertificate parsedRoot = ParseCertificate(root);
        parsedRoot.Verify(parsedRoot.GetPublicKey());

        TcbChain.RequireIssuer("Intel SGX TCB Signing");
        QeChain.RequireIssuer("Intel SGX TCB Signing");
        pck.RequireIssuer("Intel SGX PCK Platform CA");
        PckCrlChain.RequireIssuer("Intel SGX PCK Platform CA");

        PckCrlChain.Validate(root, now);
        CheckCrl(RootCrl, root, now);
        CheckCrl(PckCrl, PckCrlChain.Leaf, now);
        CheckChainRevocation(PckCrlChain);
        foreach (CertChain chain in new[] { TcbChain, QeChain, pck })
        {
            chain.Validate(root, now);
            CheckChainRevocation(chain);
        }

        bool ValidEvaluationNumber(ushort number) =>
            number >= MinimumEvaluationNumber || (allowHistoricFixture && number == 12);
    }

    private void CheckChainRevocation(CertChain chain)
    {
        for (int i = 0; i < chain.Certificates.Count; i++)
        {
            X509Certificate2 certificate = chain.Certificates[i];
            X509Certificate2 issuer = chain.Certificates[Math.Min(i + 1, chain.Certificates.Count - 1)];
            X509Crl list;
            if (CertChain.SameCertificate(issuer, TcbChain.Root))
                list = RootCrl;
            else if (CertChain.SameCertificate(issuer, PckCrlChain.Leaf))
                list = PckCrl;
            else
                throw new AttestationException("Missing revocation list for an SGX certificate issuer.");
            if (list.IsRevoked(ParseCertificate(certificate)))
                throw new AttestationException("An SGX certificate is revoked.");
        }
    }

    private static void CheckCrl(X509Crl crl, X509Certificate2 issuer, DateTimeOffset now)
    {
        BcCertificate parsed = ParseCertificate(issuer);
        AuthorityKeyIdentifier authority = AuthorityKeyIdentifier.GetInstance(
            DerOctetString.GetInstance(crl.GetExtensionValue(X509Extensions.AuthorityKeyIdentifier)).GetOctets());
        var subjectKey = (X509SubjectKeyIdentifierExtension?)issuer.Extensions["2.5.29.14"];
        var usage = (X509KeyUsageExtension?)issuer.Extensions["2.5.29.15"];
        if (!crl.IssuerDN.Equivalent(parsed.SubjectDN) || crl.ThisUpdate > now.UtcDateTime ||
            crl.NextUpdate is not { } expiry || now.UtcDateTime >= expiry ||
            subjectKey is null || authority.KeyIdentifier is null ||
            !authority.KeyIdentifier.GetOctets().AsSpan().SequenceEqual(subjectKey.SubjectKeyIdentifierBytes.Span) ||
            usage is null || (usage.KeyUsages & X509KeyUsageFlags.CrlSign) == 0)
            throw new AttestationException("Invalid issuer, key usage or validity interval for SGX revocation list.");
        crl.Verify(parsed.GetPublicKey());
    }

    private static BcCertificate ParseCertificate(X509Certificate2 certificate) =>
        new X509CertificateParser().ReadCertificate(certificate.RawData);

    private static X509Crl ParseCrl(ReadOnlyMemory<byte> bytes)
    {
        var der = new System.Formats.Asn1.AsnReader(bytes, System.Formats.Asn1.AsnEncodingRules.DER);
        ReadOnlyMemory<byte> encoded = der.ReadEncodedValue();
        if (bytes.Length != encoded.Length &&
            (bytes.Length != encoded.Length + 1 || bytes.Span[^1] != 0))
            throw new AttestationException("Unexpected trailing data in SGX revocation list.");
        var crl = new X509CrlParser().ReadCrl(encoded.ToArray());
        if (crl.GetExtensionValue(X509Extensions.AuthorityKeyIdentifier) is null ||
            crl.GetExtensionValue(X509Extensions.CrlNumber) is null ||
            crl.GetExtensionValue(X509Extensions.DeltaCrlIndicator) is not null ||
            crl.GetExtensionValue(X509Extensions.IssuingDistributionPoint) is not null ||
            crl.GetCriticalExtensionOids()?.Count > 0)
            throw new AttestationException("SGX revocation list contains unsupported or missing extensions.");
        return crl;
    }

    private CertChain AddChain(ReadOnlyMemory<byte> field)
    {
        CertChain chain = CertChain.FromPem(field.Span);
        chains.Add(chain);
        return chain;
    }

    private static ReadOnlyMemory<byte>[] ReadFields(ReadOnlyMemory<byte> bytes)
    {
        ReadOnlySpan<byte> span = bytes.Span;
        if (span.Length < 16 || BinaryPrimitives.ReadUInt32LittleEndian(span) != 1 ||
            BinaryPrimitives.ReadUInt32LittleEndian(span[4..]) != 2)
            throw new AttestationException("Unsupported SGX endorsements header.");

        uint count = BinaryPrimitives.ReadUInt32LittleEndian(span[12..]);
        if (count < FieldCount || count > (span.Length - 16) / 4)
            throw new AttestationException("Invalid SGX endorsements offsets.");

        int start = 16 + (int)count * 4;
        var fields = new ReadOnlyMemory<byte>[FieldCount];
        int previous = -1;
        for (int i = 0; i < count; i++)
        {
            uint offset = BinaryPrimitives.ReadUInt32LittleEndian(span.Slice(16 + i * 4, 4));
            if (offset >= span.Length - start || offset <= previous)
                throw new AttestationException("Invalid SGX endorsement field offset.");
            if (i is > 0 and <= FieldCount)
                fields[i - 1] = bytes.Slice(start + previous, (int)offset - previous);
            previous = (int)offset;
        }
        if (count == FieldCount)
            fields[^1] = bytes[(start + previous)..];
        return fields;
    }

    private static JsonDocument ParseSignedJson(ReadOnlyMemory<byte> bytes, string property, X509Certificate2 signer)
    {
        JsonDocument document = JsonDocument.Parse(TrimTerminator(bytes));
        try
        {
            JsonElement root = document.RootElement;
            using ECDsa key = signer.GetECDsaPublicKey() ??
                throw new AttestationException("SGX collateral signer does not have an ECDSA key.");
            SgxEvidence.RequireSignature(key, Encoding.UTF8.GetBytes(root.GetProperty(property).GetRawText()),
                Hex(root, "signature", 64));
            return document;
        }
        catch
        {
            document.Dispose();
            throw;
        }
    }

    internal static TcbInfo ParseTcbInfo(JsonElement json)
    {
        ushort version = json.GetProperty("version").GetUInt16();
        if (version is not (2 or 3) || json.GetProperty("tcbType").GetUInt16() != 0)
            throw new AttestationException("Unsupported SGX TCB version or type.");
        var levels = new List<TcbLevel>();
        foreach (JsonElement entry in json.GetProperty("tcbLevels").EnumerateArray())
        {
            JsonElement tcb = entry.GetProperty("tcb");
            byte[] components = new byte[16];
            if (version == 2)
            {
                for (int i = 0; i < components.Length; i++)
                {
                    string ordinal = (i + 1).ToString("00", CultureInfo.InvariantCulture);
                    components[i] = tcb.GetProperty($"sgxtcbcomp{ordinal}svn").GetByte();
                }
            }
            else
            {
                JsonElement list = tcb.GetProperty("sgxtcbcomponents");
                if (list.GetArrayLength() != components.Length)
                    throw new AttestationException("Invalid SGX TCB component count.");
                for (int i = 0; i < components.Length; i++)
                    components[i] = list[i].GetProperty("svn").GetByte();
            }

            _ = entry.GetProperty("tcbDate").GetDateTimeOffset();
            string status = entry.GetProperty("tcbStatus").GetString()!;
            if (status is not ("UpToDate" or "OutOfDate" or "ConfigurationNeeded" or "SWHardeningNeeded" or
                "ConfigurationAndSWHardeningNeeded" or "OutOfDateConfigurationNeeded" or "Revoked"))
                throw new AttestationException("Unknown SGX TCB status.");
            string[] advisories = entry.TryGetProperty("advisoryIDs", out JsonElement ids)
                ? ids.EnumerateArray().Select(id => id.GetString() ?? throw new AttestationException("Invalid SGX advisory ID.")).ToArray()
                : [];
            levels.Add(new TcbLevel(components, tcb.GetProperty("pcesvn").GetUInt16(), status, advisories));
        }

        _ = json.GetProperty("issueDate").GetDateTimeOffset();
        return new TcbInfo(json.GetProperty("nextUpdate").GetDateTimeOffset(), Hex(json, "fmspc", 6),
            Hex(json, "pceId", 2), json.GetProperty("tcbEvaluationDataNumber").GetUInt16(), levels);
    }

    private static QeIdentity ParseQe(JsonElement json)
    {
        if (json.GetProperty("version").GetUInt16() != 2 || json.GetProperty("id").GetString() != "QE")
            throw new AttestationException("Unsupported SGX quoting enclave identity.");
        var levels = new List<QeTcbLevel>();
        foreach (JsonElement entry in json.GetProperty("tcbLevels").EnumerateArray())
        {
            _ = entry.GetProperty("tcbDate").GetDateTimeOffset();
            string status = entry.GetProperty("tcbStatus").GetString()!;
            if (status is not ("UpToDate" or "OutOfDate" or "Revoked"))
                throw new AttestationException("Unknown SGX quoting enclave status.");
            levels.Add(new QeTcbLevel(entry.GetProperty("tcb").GetProperty("isvsvn").GetUInt16(), status));
        }
        _ = json.GetProperty("issueDate").GetDateTimeOffset();
        return new QeIdentity(json.GetProperty("nextUpdate").GetDateTimeOffset(),
            json.GetProperty("tcbEvaluationDataNumber").GetUInt16(), Hex(json, "mrsigner", 32),
            json.GetProperty("isvprodid").GetUInt16(), Hex(json, "miscselect", 4), Hex(json, "miscselectMask", 4),
            Hex(json, "attributes", 16), Hex(json, "attributesMask", 16), levels);
    }

    private static byte[] Hex(JsonElement source, string member, int length)
    {
        byte[] bytes = Convert.FromHexString(source.GetProperty(member).GetString()!);
        if (bytes.Length != length)
            throw new AttestationException($"Invalid SGX collateral field length for {member}.");
        return bytes;
    }

    private static ReadOnlyMemory<byte> TrimTerminator(ReadOnlyMemory<byte> bytes) =>
        !bytes.IsEmpty && bytes.Span[^1] == 0 ? bytes[..^1] : bytes;

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (CertChain chain in chains)
            chain.Dispose();
    }
}

internal sealed record TcbInfo(DateTimeOffset NextUpdate, byte[] Fmspc, byte[] PceId, ushort EvaluationNumber,
    IReadOnlyList<TcbLevel> Levels);
internal sealed record TcbLevel(byte[] Components, ushort PceSvn, string Status, string[] Advisories);
internal sealed record QeIdentity(DateTimeOffset NextUpdate, ushort EvaluationNumber, byte[] Signer, ushort Product,
    byte[] MiscSelect, byte[] MiscMask, byte[] Attributes, byte[] AttributeMask, IReadOnlyList<QeTcbLevel> Levels);
internal sealed record QeTcbLevel(ushort SecurityVersion, string Status);
