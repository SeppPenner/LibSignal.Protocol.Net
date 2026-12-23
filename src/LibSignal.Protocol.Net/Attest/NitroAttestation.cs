// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/nitro.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Google.Protobuf;
using LibSignal.Attest.Dcap;
using LibSignal.Attest.Noise;
using LibSignal.Attest.Proto.Svr;

namespace LibSignal.Attest;

/// <summary>Validates an AWS Nitro enclave document and establishes a hybrid Noise handshake.</summary>
public static class NitroAttestation
{
    /// <summary>Starts a handshake from an SVR message using the expected Nitro PCR measurements and Raft group.</summary>
    /// <param name="message">The serialized SVR handshake-start protobuf.</param>
    /// <param name="expectedPcrs">The trusted SHA-384 values for PCRs 0, 1, and 2.</param>
    /// <param name="expectedConfig">The expected configuration of the attested Raft group.</param>
    /// <param name="now">The time at which to check the attestation certificate chain.</param>
    public static EnclaveHandshake Start(ReadOnlySpan<byte> message, IReadOnlyDictionary<int, ReadOnlyMemory<byte>> expectedPcrs,
        RaftConfig expectedConfig, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(expectedPcrs);
        ArgumentNullException.ThrowIfNull(expectedConfig);
        if (expectedPcrs.Count != 3 || !HasPcr(0) || !HasPcr(1) || !HasPcr(2))
            throw new ArgumentException("Expected 48-byte trusted values for Nitro PCRs 0, 1 and 2.", nameof(expectedPcrs));

        ClientHandshakeStart start = Svr2Attestation.Parse(message);
        NitroDocument document = VerifyDocument(start.Evidence.Memory, now);
        document.ValidatePcrs(expectedPcrs);
        if (document.UserData is null)
            throw new AttestationException("The Nitro document omits user data.");

        AttestationData data;
        try
        {
            data = AttestationData.Parser.ParseFrom(document.UserData);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new AttestationException("Invalid Nitro attestation user data.", error);
        }

        var claims = new EnclaveClaims(data.PublicKey.ToByteArray(), data.GroupConfig, data.MinimumLimits);
        claims.Validate(expectedConfig, enforceSgxMinimum: false);
        return new EnclaveHandshake(claims, NoisePattern.NkHfs);

        bool HasPcr(int index) => expectedPcrs.TryGetValue(index, out ReadOnlyMemory<byte> value) && value.Length == 48;
    }

    internal static NitroDocument VerifyDocument(ReadOnlyMemory<byte> evidence, DateTimeOffset now)
    {
        try
        {
            NitroCoseSign1 sign1 = NitroCoseSign1.Parse(evidence);
            NitroDocument document = NitroDocument.Parse(sign1.Payload);
            using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(document.Certificate);
            using X509Certificate2 root = LoadRoot();
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationTime = now.UtcDateTime;
            try
            {
                foreach (byte[] bytes in document.Bundle)
                    chain.ChainPolicy.ExtraStore.Add(X509CertificateLoader.LoadCertificate(bytes));
                if (!chain.Build(certificate))
                    throw new AttestationException("The Nitro document certificate chain failed validation.");
            }
            finally
            {
                foreach (X509Certificate2 cert in chain.ChainPolicy.ExtraStore)
                    cert.Dispose();
            }
            using ECDsa key = certificate.GetECDsaPublicKey() ??
                throw new AttestationException("The Nitro document signing key is not ECDSA.");
            if (key.KeySize != 384 || !key.VerifyData(sign1.EncodeSignatureStructure(), sign1.Signature,
                HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new AttestationException("Invalid signature for Nitro document.");
            return document;
        }
        catch (Exception error) when (error is CborContentException || SgxAttestation.IsParsingOrCertificateError(error))
        {
            throw new AttestationException("Invalid Nitro enclave evidence.", error);
        }
    }

    private static X509Certificate2 LoadRoot()
    {
        using Stream stream = typeof(NitroAttestation).Assembly.GetManifestResourceStream("Attest.NitroRoot.pem")!;
        using var reader = new StreamReader(stream);
        return X509Certificate2.CreateFromPem(reader.ReadToEnd());
    }
}

internal sealed record NitroCoseSign1(byte[] Protected, byte[] Payload, byte[] Signature)
{
    internal static NitroCoseSign1 Parse(ReadOnlyMemory<byte> bytes)
    {
        var reader = new CborReader(bytes);
        if (reader.PeekState() == CborReaderState.Tag && reader.ReadTag() != (CborTag)18)
            throw new AttestationException("Unexpected Nitro COSE tag.");
        reader.ReadStartArray();
        byte[] header = reader.ReadByteString();
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            reader.SkipValue();
            reader.SkipValue();
        }
        reader.ReadEndMap();
        byte[] payload = reader.ReadByteString();
        byte[] signature = reader.ReadByteString();
        reader.ReadEndArray();

        var protectedHeader = new CborReader(header);
        protectedHeader.ReadStartMap();
        if (protectedHeader.ReadInt32() != 1 || protectedHeader.ReadInt32() != -35)
            throw new AttestationException("The Nitro COSE algorithm is not ES384.");
        protectedHeader.ReadEndMap();
        if (reader.BytesRemaining != 0 || protectedHeader.BytesRemaining != 0 ||
            payload.Length is 0 or >= 16384 || signature.Length != 96)
            throw new AttestationException("Invalid Nitro COSE header, payload or signature length.");

        return new NitroCoseSign1(header, payload, signature);
    }

    internal byte[] EncodeSignatureStructure()
    {
        var writer = new CborWriter(CborConformanceMode.Canonical);
        writer.WriteStartArray(4);
        writer.WriteTextString("Signature1");
        writer.WriteByteString(Protected);
        writer.WriteByteString([]);
        writer.WriteByteString(Payload);
        writer.WriteEndArray();
        return writer.Encode();
    }
}

internal sealed record NitroDocument(Dictionary<int, byte[]> Pcrs, byte[] Certificate, List<byte[]> Bundle, byte[]? UserData)
{
    internal static NitroDocument Parse(ReadOnlyMemory<byte> payload)
    {
        var reader = new CborReader(payload);
        var fields = new Dictionary<string, ReadOnlyMemory<byte>>(StringComparer.Ordinal);
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            string key = reader.ReadTextString();
            if (!fields.TryAdd(key, reader.ReadEncodedValue()))
                throw new AttestationException("Duplicate field in the Nitro document.");
        }
        reader.ReadEndMap();
        if (reader.BytesRemaining != 0 ||
            new CborReader(fields["module_id"]).ReadTextString().Length == 0 ||
            new CborReader(fields["digest"]).ReadTextString() != "SHA384" ||
            new CborReader(fields["timestamp"]).ReadInt64() <= 0)
            throw new AttestationException("Invalid Nitro module ID, digest or timestamp.");

        var pcrs = new Dictionary<int, byte[]>();
        var pcrReader = new CborReader(fields["pcrs"]);
        pcrReader.ReadStartMap();
        while (pcrReader.PeekState() != CborReaderState.EndMap)
        {
            int index = pcrReader.ReadInt32();
            byte[] value = pcrReader.ReadByteString();
            if (index is < 0 or >= 32 || value.Length is not (32 or 48 or 64) || !pcrs.TryAdd(index, value))
                throw new AttestationException("Invalid Nitro PCR data.");
        }
        pcrReader.ReadEndMap();
        if (pcrs.Count == 0)
            throw new AttestationException("The Nitro document has no PCRs.");

        byte[] certificate = new CborReader(fields["certificate"]).ReadByteString();
        var bundleReader = new CborReader(fields["cabundle"]);
        var bundle = new List<byte[]>();
        bundleReader.ReadStartArray();
        while (bundleReader.PeekState() != CborReaderState.EndArray)
        {
            if (bundleReader.PeekState() is CborReaderState.ByteString or CborReaderState.StartIndefiniteLengthByteString)
            {
                byte[] der = bundleReader.ReadByteString();
                if (der.Length is > 0 and <= 1024)
                    bundle.Add(der);
            }
            else
            {
                bundleReader.SkipValue();
            }
        }
        bundleReader.ReadEndArray();
        if (certificate.Length is 0 or > 1024 || bundle.Count == 0)
            throw new AttestationException("Missing or invalid Nitro certificate data.");
        _ = Optional("public_key", 1024);
        _ = Optional("nonce", 10);
        return new NitroDocument(pcrs, certificate, bundle, Optional("user_data", 512));

        byte[]? Optional(string name, int maximum)
        {
            if (!fields.TryGetValue(name, out ReadOnlyMemory<byte> field))
                return null;
            var value = new CborReader(field);
            if (value.PeekState() == CborReaderState.Null)
                return [];
            byte[] result = value.ReadByteString();
            if (result.Length > maximum)
                throw new AttestationException($"Invalid Nitro document field length for {name}.");
            return result;
        }
    }

    internal void ValidatePcrs(IReadOnlyDictionary<int, ReadOnlyMemory<byte>> expected)
    {
        foreach (var (index, value) in expected)
        {
            if (!Pcrs.TryGetValue(index, out byte[]? measured) ||
                !CryptographicOperations.FixedTimeEquals(value.Span, measured))
                throw new AttestationException("The Nitro PCR measurement does not match the trusted value.");
        }
    }
}
