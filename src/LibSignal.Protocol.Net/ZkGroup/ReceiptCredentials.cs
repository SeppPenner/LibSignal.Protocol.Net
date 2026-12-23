// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/receipts/receipt_credential.rs, receipt_credential_request.rs,
// receipt_credential_request_context.rs, receipt_credential_response.rs, receipt_credential_presentation.rs,
// rust/zkgroup/src/api/server_params.rs, rust/zkgroup/src/crypto/receipt_struct.rs,
// rust/zkgroup/src/crypto/receipt_credential_request.rs and rust/zkgroup/src/crypto/proofs.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>Private client state for requesting and receiving a receipt credential.</summary>
public sealed class ReceiptCredentialRequestContext
{
    private readonly byte[] serial;
    private readonly Scalar key;
    private readonly Scalar nonce;

    private ReceiptCredentialRequestContext(byte[] serial, Scalar key, Scalar nonce, ReceiptCredentialRequest request) =>
        (this.serial, this.key, this.nonce, Request) = (serial, key, nonce, request);

    /// <summary>The request sent to the issuer.</summary>
    public ReceiptCredentialRequest Request { get; }

    /// <summary>Creates a request context from a 16-byte serial number and fresh 32-byte randomness.</summary>
    public static ReceiptCredentialRequestContext Create(ReadOnlySpan<byte> serial, ReadOnlySpan<byte> randomness)
    {
        if (serial.Length != 16)
            throw new ArgumentException("Expected a 16-byte receipt serial number.", nameof(serial));
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20210919_Random_ServerPublicParams_CreateReceiptCredentialRequestContext"u8, randomness);
        var key = sho.GetScalar();
        var publicKey = key * RistrettoPoint.BasePoint;
        var nonce = sho.GetScalar();
        var request = new ReceiptCredentialRequest(publicKey, new(nonce * RistrettoPoint.BasePoint,
            nonce * publicKey + ReceiptProofs.SerialPoint(serial)));
        return new(serial.ToArray(), key, nonce, request);
    }

    /// <summary>Verifies the response and opens the receipt credential.</summary>
    public ReceiptCredential Receive(ServerPublicParams server, ReceiptCredentialResponse response)
    {
        if (!CredentialTime.IsDayAligned(response.ExpirationTime) ||
            !ReceiptProofs.Issuance.Verify(response.Proof, ReceiptProofs.IssuancePoints(server.ReceiptKey, Request,
                response.Blinded, response.ExpirationTime, response.Level), []))
            throw new CryptographicException("Invalid receipt credential response.");
        return new(response.Blinded.Open(key), response.ExpirationTime, response.Level, serial);
    }

    /// <summary>Serializes the private request context in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(serial);
        writer.Write(key);
        writer.Write(Request.PublicKey);
        writer.Write(nonce);
        Request.Ciphertext.Write(writer);
    });

    /// <summary>Deserializes a receipt credential request context.</summary>
    public static ReceiptCredentialRequestContext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var serial = reader.Take(16).ToArray();
        var key = reader.Scalar();
        var publicKey = reader.Point();
        var nonce = reader.Scalar();
        var result = new ReceiptCredentialRequestContext(serial, key, nonce, new(publicKey, AttributePoints.Read(ref reader)));
        reader.Finish();
        return result;
    }
}

/// <summary>A blinded receipt credential request sent to the server.</summary>
public sealed class ReceiptCredentialRequest
{
    internal ReceiptCredentialRequest(RistrettoPoint publicKey, AttributePoints ciphertext) =>
        (PublicKey, Ciphertext) = (publicKey, ciphertext);

    internal RistrettoPoint PublicKey { get; }
    internal AttributePoints Ciphertext { get; }

    /// <summary>Issues a receipt credential with the specified expiration, level and 32-byte randomness.</summary>
    public ReceiptCredentialResponse Issue(ServerSecretParams server, ulong expirationTime, ulong level, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20210919_Random_ServerSecretParams_IssueReceiptCredential"u8, randomness);
        var key = server.ReceiptKey;
        var credential = key.ComputeCredential([ReceiptProofs.MetadataPoint(expirationTime, level)], sho);
        var r = sho.GetScalar();
        var blinded = new LegacyBlindedCredential(credential.T, credential.U,
            key.Y[1] * Ciphertext.First + r * RistrettoPoint.BasePoint,
            key.Y[1] * Ciphertext.Second + r * PublicKey + credential.V);
        var proof = ReceiptProofs.Issuance.Prove(LegacyProofs.IssuanceScalars(key, r, 2),
            ReceiptProofs.IssuancePoints(key.Public, this, blinded, expirationTime, level), [],
            sho.SqueezeAndRatchet(32));
        return new(expirationTime, level, blinded, proof);
    }

    /// <summary>Serializes the request in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(PublicKey);
        Ciphertext.Write(writer);
    });

    /// <summary>Deserializes a receipt credential request.</summary>
    public static ReceiptCredentialRequest Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ReceiptCredentialRequest(reader.Point(), AttributePoints.Read(ref reader));
        reader.Finish();
        return result;
    }
}

/// <summary>A server-issued blinded receipt credential and its proof.</summary>
public sealed class ReceiptCredentialResponse
{
    internal ReceiptCredentialResponse(ulong expirationTime, ulong level, LegacyBlindedCredential blinded, byte[] proof) =>
        (ExpirationTime, Level, Blinded, Proof) = (expirationTime, level, blinded, proof);

    /// <summary>The receipt expiration in Unix epoch seconds.</summary>
    public ulong ExpirationTime { get; }

    /// <summary>The receipt level assigned by the issuing server.</summary>
    public ulong Level { get; }

    internal LegacyBlindedCredential Blinded { get; }
    internal byte[] Proof { get; }

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(ExpirationTime);
        writer.Write(Level);
        Blinded.Write(writer);
        writer.WriteVector(Proof);
    });

    /// <summary>Deserializes a receipt credential response.</summary>
    public static ReceiptCredentialResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ReceiptCredentialResponse(reader.UInt64(), reader.UInt64(),
            LegacyBlindedCredential.Read(ref reader), reader.ByteVector());
        reader.Finish();
        return result;
    }
}

/// <summary>A receipt credential that the client can present for redemption.</summary>
public sealed class ReceiptCredential
{
    private readonly Credential credential;
    private readonly byte[] serial;

    internal ReceiptCredential(Credential credential, ulong expirationTime, ulong level, byte[] serial) =>
        (this.credential, ExpirationTime, Level, this.serial) = (credential, expirationTime, level, serial);

    /// <summary>The receipt expiration in Unix epoch seconds.</summary>
    public ulong ExpirationTime { get; }

    /// <summary>The receipt level assigned by the issuing server.</summary>
    public ulong Level { get; }

    /// <summary>Creates a presentation with 32 bytes of fresh randomness.</summary>
    public ReceiptCredentialPresentation Present(ServerPublicParams server, ReadOnlySpan<byte> randomness)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKGroup_20210919_Random_ServerPublicParams_CreateReceiptCredentialPresentation"u8, randomness);
        var z = sho.GetScalar();
        var cx0 = z * LegacySystem.Gx0 + credential.U;
        var cx1 = z * LegacySystem.Gx1 + credential.T * credential.U;
        var cy = new[] { z * LegacySystem.Gy[0], z * LegacySystem.Gy[1] };
        var cv = z * LegacySystem.Gv + credential.V;
        var commitments = new LegacyPresentationProof(cx0, cx1, cy, cv, []);
        var witnesses = new Dictionary<string, Scalar> { ["z"] = z, ["t"] = credential.T, ["-zt"] = -z * credential.T };
        var proof = ReceiptProofs.Presentation.Prove(witnesses,
            ReceiptProofs.PresentationPoints(server.ReceiptKey, commitments, z * server.ReceiptKey.I), [],
            sho.SqueezeAndRatchet(32));
        return new(commitments with { Proof = proof }, ExpirationTime, Level, serial);
    }

    /// <summary>Serializes the receipt credential for local storage.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        credential.Write(writer);
        writer.Write(ExpirationTime);
        writer.Write(Level);
        writer.Write(serial);
    });

    /// <summary>Deserializes a stored receipt credential.</summary>
    public static ReceiptCredential Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ReceiptCredential(Credential.Read(ref reader), reader.UInt64(), reader.UInt64(), reader.Take(16).ToArray());
        reader.Finish();
        return result;
    }
}

/// <summary>A receipt credential presentation for the verifying server.</summary>
public sealed class ReceiptCredentialPresentation
{
    private readonly LegacyPresentationProof proof;
    private readonly byte[] serial;

    internal ReceiptCredentialPresentation(LegacyPresentationProof proof, ulong expirationTime, ulong level, byte[] serial) =>
        (this.proof, ExpirationTime, Level, this.serial) = (proof, expirationTime, level, serial);

    /// <summary>The expiration time authenticated by the presentation.</summary>
    public ulong ExpirationTime { get; }

    /// <summary>The receipt level authenticated by the presentation.</summary>
    public ulong Level { get; }

    /// <summary>Returns the revealed receipt serial number.</summary>
    public byte[] GetSerial() => (byte[])serial.Clone();

    /// <summary>Verifies the presentation and authenticates the receipt attributes.</summary>
    public bool Verify(ServerSecretParams server)
    {
        var key = server.ReceiptKey;
        var z = proof.ComputeZ(key, [ReceiptProofs.MetadataPoint(ExpirationTime, Level), ReceiptProofs.SerialPoint(serial)]);
        return ReceiptProofs.Presentation.Verify(proof.Proof, ReceiptProofs.PresentationPoints(key.Public, proof, z), []);
    }

    /// <summary>Serializes the presentation in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        proof.Write(writer);
        writer.Write(ExpirationTime);
        writer.Write(Level);
        writer.Write(serial);
    });

    /// <summary>Deserializes a receipt credential presentation.</summary>
    public static ReceiptCredentialPresentation Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new ReceiptCredentialPresentation(LegacyPresentationProof.Read(ref reader, 2),
            reader.UInt64(), reader.UInt64(), reader.Take(16).ToArray());
        reader.Finish();
        return result;
    }
}

internal static class ReceiptProofs
{
    internal static readonly Statement Issuance = MakeIssuance();
    internal static readonly Statement Presentation = MakePresentation();

    internal static RistrettoPoint SerialPoint(ReadOnlySpan<byte> serial)
    {
        Span<byte> bytes = stackalloc byte[32];
        bytes.Clear();
        serial.CopyTo(bytes);
        return Scalar.FromBytesModOrder(bytes) * LegacySystem.Gm[1];
    }

    internal static RistrettoPoint MetadataPoint(ulong expirationTime, ulong level)
    {
        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, expirationTime);
        BinaryPrimitives.WriteUInt64BigEndian(bytes[8..], level);
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20210919_Receipt_CalcM1"u8, bytes);
        return sho.GetScalar() * LegacySystem.Gm[0];
    }

    internal static Dictionary<string, RistrettoPoint> IssuancePoints(LegacyPublicKey key, ReceiptCredentialRequest request,
        LegacyBlindedCredential blinded, ulong expirationTime, ulong level)
    {
        var points = LegacyProofs.IssuancePoints(key, request.PublicKey, blinded, 2);
        points.Add("D1", request.Ciphertext.First);
        points.Add("D2", request.Ciphertext.Second);
        points.Add("M1", MetadataPoint(expirationTime, level));
        return points;
    }

    internal static Dictionary<string, RistrettoPoint> PresentationPoints(LegacyPublicKey key, LegacyPresentationProof proof,
        RistrettoPoint z)
    {
        var points = proof.CorePoints(z, key.I);
        points.Add("C_y1", proof.Cy[0]);
        points.Add("C_y2", proof.Cy[1]);
        points.Add("G_y1", LegacySystem.Gy[0]);
        points.Add("G_y2", LegacySystem.Gy[1]);
        return points;
    }

    private static Statement MakeIssuance()
    {
        var statement = new Statement();
        statement.Add("C_W", ("w", "G_w"), ("wprime", "G_wprime"));
        statement.Add("G_V-I", ("x0", "G_x0"), ("x1", "G_x1"), ("y1", "G_y1"), ("y2", "G_y2"));
        statement.Add("S1", ("y2", "D1"), ("rprime", "G"));
        statement.Add("S2", ("y2", "D2"), ("rprime", "Y"), ("w", "G_w"), ("x0", "U"), ("x1", "tU"), ("y1", "M1"));
        return statement;
    }

    private static Statement MakePresentation()
    {
        var statement = new Statement();
        statement.Add("Z", ("z", "I"));
        statement.Add("C_x1", ("t", "C_x0"), ("-zt", "G_x0"), ("z", "G_x1"));
        statement.Add("C_y1", ("z", "G_y1"));
        statement.Add("C_y2", ("z", "G_y2"));
        return statement;
    }
}
