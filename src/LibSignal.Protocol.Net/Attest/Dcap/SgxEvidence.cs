// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/dcap/evidence.rs, sgx_quote.rs and sgx_report_body.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace LibSignal.Attest.Dcap;

internal sealed class SgxEvidence : IExpireable, IDisposable
{
    private const int QuoteBodySize = 432;
    private const int SignatureHeaderSize = 578;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal SgxEvidence(ReadOnlyMemory<byte> source)
    {
        ReadOnlySpan<byte> bytes = source.Span;
        if (bytes.Length < QuoteBodySize + 4 || BinaryPrimitives.ReadUInt16LittleEndian(bytes) != 3 ||
            BinaryPrimitives.ReadUInt16LittleEndian(bytes[2..]) != 2)
            throw new AttestationException("Expected an SGX quote v3 using ECDSA P-256.");

        uint signatureLength = BinaryPrimitives.ReadUInt32LittleEndian(bytes[QuoteBodySize..]);
        if (signatureLength < SignatureHeaderSize + 6 || signatureLength > bytes.Length - QuoteBodySize - 4)
            throw new AttestationException("Invalid SGX quote signature length.");

        Quote = source[..QuoteBodySize];
        SignedData = source.Slice(QuoteBodySize + 4, (int)signatureLength);
        ClaimsBytes = source[(QuoteBodySize + 4 + (int)signatureLength)..];
        ReadOnlySpan<byte> signature = SignedData.Span;
        int authLength = BinaryPrimitives.ReadUInt16LittleEndian(signature[576..]);
        int certOffset = SignatureHeaderSize + authLength;
        if (certOffset + 6 > signature.Length ||
            BinaryPrimitives.ReadUInt16LittleEndian(signature[certOffset..]) != 5)
            throw new AttestationException("Missing PCK certificate chain in the SGX quote.");

        uint certLength = BinaryPrimitives.ReadUInt32LittleEndian(signature[(certOffset + 2)..]);
        if (certLength != signature.Length - certOffset - 6)
            throw new AttestationException("Invalid PCK certificate chain length.");

        Claims = ParseClaims(ClaimsBytes.Span);
        PckChain = CertChain.FromPem(signature[(certOffset + 6)..]);
        try
        {
            X509Extension extension = PckChain.Leaf.Extensions[SgxPckExtension.Oid] ??
                throw new AttestationException("The PCK certificate has no SGX extension.");
            PckExtension = SgxPckExtension.Parse(extension.RawData);
        }
        catch
        {
            PckChain.Dispose();
            throw;
        }
    }

    private ReadOnlyMemory<byte> Quote { get; }
    private ReadOnlyMemory<byte> SignedData { get; }
    private ReadOnlyMemory<byte> ClaimsBytes { get; }
    internal ReadOnlySpan<byte> Vendor => Quote.Span.Slice(12, 16);
    internal ReadOnlySpan<byte> EnclaveMeasurement => Quote.Span.Slice(48 + 64, 32);
    internal bool IsDebug => (Quote.Span[48 + 48] & 2) != 0;
    internal ReadOnlySpan<byte> QeReport => SignedData.Span.Slice(128, 384);
    internal CertChain PckChain { get; }
    internal SgxPckExtension PckExtension { get; }
    internal Dictionary<string, byte[]> Claims { get; }

    internal void VerifySignatures()
    {
        using ECDsa pck = PckChain.Leaf.GetECDsaPublicKey() ??
            throw new AttestationException("The PCK certificate has no ECDSA key.");
        ReadOnlySpan<byte> signed = SignedData.Span;
        RequireSignature(pck, QeReport, signed.Slice(512, 64));
        ReadOnlySpan<byte> attestPublicKey = signed.Slice(64, 64);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(attestPublicKey);
        int authLength = BinaryPrimitives.ReadUInt16LittleEndian(signed[576..]);
        hash.AppendData(signed.Slice(SignatureHeaderSize, authLength));
        RequireReportData(QeReport[320..], hash.GetHashAndReset());

        using ECDsa attestKey = CreateP256(attestPublicKey);
        RequireSignature(attestKey, Quote.Span, signed[..64]);
        RequireReportData(Quote.Span[(48 + 320)..], SHA256.HashData(ClaimsBytes.Span));
    }

    internal static ECDsa CreateP256(ReadOnlySpan<byte> xy) => ECDsa.Create(new ECParameters
    {
        Curve = ECCurve.NamedCurves.nistP256,
        Q = new ECPoint { X = xy[..32].ToArray(), Y = xy[32..].ToArray() },
    });

    internal static void RequireSignature(ECDsa publicKey, ReadOnlySpan<byte> content, ReadOnlySpan<byte> signature)
    {
        if (publicKey.KeySize != 256 || signature.Length != 64 ||
            !publicKey.VerifyData(content, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new AttestationException("Invalid SGX ECDSA signature.");
    }

    private static void RequireReportData(ReadOnlySpan<byte> reportData, ReadOnlySpan<byte> hash)
    {
        if (!reportData[..32].SequenceEqual(hash) || reportData[32..].ContainsAnyExcept((byte)0) ||
            !hash.ContainsAnyExcept((byte)0))
            throw new AttestationException("SGX report data does not bind the attested payload.");
    }

    internal static Dictionary<string, byte[]> ParseClaims(ReadOnlySpan<byte> bytes)
    {
        if (TakeUInt64(ref bytes) != 1)
            throw new AttestationException("Unsupported SGX custom claims version.");

        ulong count = TakeUInt64(ref bytes);
        if (count > 256)
            throw new AttestationException("Too many SGX custom claims.");

        var claims = new Dictionary<string, byte[]>((int)count, StringComparer.Ordinal);
        for (ulong i = 0; i < count; i++)
        {
            ulong nameLength = TakeUInt64(ref bytes);
            ulong valueLength = TakeUInt64(ref bytes);
            if (nameLength > 1024 || valueLength > 1024 * 1024 || nameLength + valueLength > (ulong)bytes.Length)
                throw new AttestationException("Invalid SGX custom claim length.");
            ReadOnlySpan<byte> name = bytes[..(int)nameLength];
            if (!name.IsEmpty && name[^1] == 0)
                name = name[..^1];
            claims[StrictUtf8.GetString(name)] = bytes.Slice((int)nameLength, (int)valueLength).ToArray();
            bytes = bytes[(int)(nameLength + valueLength)..];
        }
        if (!bytes.IsEmpty)
            throw new AttestationException("Trailing data in SGX custom claims.");
        return claims;
    }

    private static ulong TakeUInt64(ref ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 8)
            throw new AttestationException("Truncated SGX custom claims.");
        ulong value = BinaryPrimitives.ReadUInt64LittleEndian(bytes);
        bytes = bytes[8..];
        return value;
    }

    /// <inheritdoc/>
    public bool ValidAt(DateTimeOffset time) => PckChain.ValidAt(time);

    /// <inheritdoc/>
    public void Dispose() => PckChain.Dispose();
}
