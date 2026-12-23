// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/device-transfer/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace LibSignal.DeviceTransfer;

/// <summary>Specifies the DER encoding used for a device transfer private key.</summary>
public enum DeviceTransferKeyFormat : byte
{
    /// <summary>PKCS#8 PrivateKeyInfo.</summary>
    Pkcs8 = 0,
    /// <summary>The PKCS#1 RSA private key format.</summary>
    KeySpecific = 1,
}

/// <summary>Creates RSA private keys and self-signed certificates for device-to-device transfer.</summary>
public static class DeviceTransferCertificates
{
    private const string Sha256WithRsa = "1.2.840.113549.1.1.11";

    /// <summary>Generates an RSA private key and returns its DER encoding.</summary>
    public static byte[] CreateRsaPrivateKey(int bits, DeviceTransferKeyFormat format = DeviceTransferKeyFormat.Pkcs8)
    {
        using RSA rsa = RSA.Create(bits);
        return format == DeviceTransferKeyFormat.Pkcs8 ? rsa.ExportPkcs8PrivateKey() : rsa.ExportRSAPrivateKey();
    }

    /// <summary>Creates a DER certificate from a PKCS#8 or PKCS#1 RSA private key.</summary>
    /// <remarks>The certificate starts one day in the past to allow for device clock skew.</remarks>
    public static byte[] CreateSelfSignedCertificate(ReadOnlySpan<byte> privateKey, string name, uint daysToExpire) =>
        CreateSelfSignedCertificate(privateKey, name, daysToExpire, DateTimeOffset.UtcNow);

    internal static byte[] CreateSelfSignedCertificate(ReadOnlySpan<byte> privateKey, string name, uint daysToExpire,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(name);
        using RSA rsa = RSA.Create();
        int read;
        try
        {
            rsa.ImportPkcs8PrivateKey(privateKey, out read);
        }
        catch (CryptographicException)
        {
            rsa.ImportRSAPrivateKey(privateKey, out read);
        }
        if (read != privateKey.Length)
            throw new CryptographicException("Trailing data after the device transfer private key.");

        var distinguishedName = new AsnWriter(AsnEncodingRules.DER);
        using (distinguishedName.PushSequence())
        {
            WriteNameEntry(distinguishedName, "2.5.4.3", name);
            WriteNameEntry(distinguishedName, "2.5.4.10", "Signal Foundation");
            WriteNameEntry(distinguishedName, "2.5.4.11", "Device Transfer");
        }

        var signed = new AsnWriter(AsnEncodingRules.DER);
        using (signed.PushSequence())
        {
            // The upstream X.509 builder defaults to version 1 and serial number zero.
            signed.WriteInteger(0);
            WriteSignatureAlgorithm(signed);
            signed.WriteEncodedValue(distinguishedName.Encode());
            using (signed.PushSequence())
            {
                WriteCertificateTime(signed, now.AddDays(-1));
                WriteCertificateTime(signed, now.AddDays(daysToExpire));
            }
            signed.WriteEncodedValue(distinguishedName.Encode());
            signed.WriteEncodedValue(rsa.ExportSubjectPublicKeyInfo());
        }

        byte[] tbs = signed.Encode();
        byte[] signature = rsa.SignData(tbs, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var certificate = new AsnWriter(AsnEncodingRules.DER);
        using (certificate.PushSequence())
        {
            certificate.WriteEncodedValue(tbs);
            WriteSignatureAlgorithm(certificate);
            certificate.WriteBitString(signature);
        }
        return certificate.Encode();
    }

    private static void WriteSignatureAlgorithm(AsnWriter writer)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(Sha256WithRsa);
            writer.WriteNull();
        }
    }

    private static void WriteNameEntry(AsnWriter writer, string oid, string value)
    {
        using (writer.PushSetOf())
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        }
    }

    private static void WriteCertificateTime(AsnWriter writer, DateTimeOffset time)
    {
        time = time.ToUniversalTime();
        if (time.Year is >= 1950 and <= 2049)
            writer.WriteUtcTime(time);
        else
            writer.WriteGeneralizedTime(time, omitFractionalSeconds: true);
    }
}
