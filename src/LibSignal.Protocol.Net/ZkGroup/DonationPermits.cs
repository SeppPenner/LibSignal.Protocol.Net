// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/donations/donation_permit.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>A server key pair for issuing and verifying donation permits with one expiration.</summary>
public sealed class DonationPermitDerivedKeyPair
{
    private DonationPermitDerivedKeyPair(EndorsementDerivedKey key, ulong expiration) => (Key, Expiration) = (key, expiration);

    internal EndorsementDerivedKey Key { get; }

    /// <summary>The key's permit expiration in Unix epoch seconds.</summary>
    public ulong Expiration { get; }

    /// <summary>Derives the permit key from the server parameters for the selected expiration.</summary>
    public static DonationPermitDerivedKeyPair ForExpiration(ulong expiration, ServerSecretParams server) =>
        ForExpiration(expiration, server.GetEndorsementRootKeyPair());

    /// <summary>Derives the permit key from a dedicated root key for the selected expiration.</summary>
    public static DonationPermitDerivedKeyPair ForExpiration(ulong expiration, EndorsementServerRootKeyPair root)
    {
        using var tag = Tag(expiration);
        return new(root.Key.Derive(tag), expiration);
    }

    internal static ShoHmacSha256 Tag(ulong expiration)
    {
        var sho = new ShoHmacSha256("20260611_Signal_DonationPermitEndorsement"u8);
        sho.AbsorbUInt64(expiration);
        return sho;
    }

    /// <summary>Serializes the key pair in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Key.Write(writer);
        writer.Write(Expiration);
    });

    /// <summary>Deserializes a derived donation permit key pair.</summary>
    public static DonationPermitDerivedKeyPair Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new DonationPermitDerivedKeyPair(EndorsementDerivedKey.Read(ref reader), reader.UInt64());
        reader.Finish();
        return result;
    }
}

/// <summary>A batch request for blind donation permit issuance.</summary>
public sealed class DonationPermitRequest
{
    internal DonationPermitRequest(RistrettoPoint[] blinded) => Blinded = blinded;

    internal RistrettoPoint[] Blinded { get; }

    /// <summary>The number of permits requested.</summary>
    public int Count => Blinded.Length;

    /// <summary>Serializes the request in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        WritePoints(writer);
    });

    /// <summary>Deserializes a donation permit request.</summary>
    public static DonationPermitRequest Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new DonationPermitRequest(ReadPoints(ref reader));
        reader.Finish();
        return result;
    }

    internal void WritePoints(BinaryWriter writer)
    {
        writer.Write((ulong)Count);
        foreach (var point in Blinded)
            writer.Write(point);
    }

    internal static RistrettoPoint[] ReadPoints(ref BincodeReader reader)
    {
        var points = new RistrettoPoint[reader.Length(RistrettoPoint.EncodedSize)];
        for (int i = 0; i < points.Length; i++)
            points[i] = reader.Point();
        return points;
    }
}

/// <summary>Private client state needed to open blind donation permits.</summary>
public sealed class DonationPermitRequestContext
{
    private readonly byte[][] nonces;
    private readonly Scalar[] blinding;

    private DonationPermitRequestContext(byte[][] nonces, Scalar[] blinding, RistrettoPoint[] points) =>
        (this.nonces, this.blinding, Request) = (nonces, blinding, new DonationPermitRequest(points));

    /// <summary>The blinded request for the issuing server.</summary>
    public DonationPermitRequest Request { get; }

    /// <summary>Creates independent nonces and blinding scalars from 32 bytes of fresh randomness.</summary>
    public static DonationPermitRequestContext Create(int count, ReadOnlySpan<byte> randomness)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        using var sho = ShoExtensions.Seeded("20260611_Signal_DonationPermitEndorsement_RequestContext"u8, randomness);
        var nonces = new byte[count][];
        var blinding = new Scalar[count];
        var points = new RistrettoPoint[count];
        for (int i = 0; i < count; i++)
        {
            nonces[i] = sho.SqueezeAndRatchet(32);
            blinding[i] = sho.GetScalar();
            points[i] = blinding[i] * DonationPermit.NoncePoint(nonces[i]);
        }
        return new(nonces, blinding, points);
    }

    /// <summary>Verifies the response against the pinned endorsement public key and opens the permits in request order.</summary>
    public DonationPermit[] Receive(DonationPermitResponse response, EndorsementPublicKey root, ulong currentTime)
    {
        if (!EndorsementExpiration.IsValid(response.Expiration, currentTime))
            throw new CryptographicException("Invalid donation permit expiration.");
        using var tag = DonationPermitDerivedKeyPair.Tag(response.Expiration);
        var key = EndorsementRootKey.DerivePublicKey(root.Point, tag);
        var endorsements = response.Endorsements.Receive(Request.Blinded, key);

        var permits = new DonationPermit[endorsements.Length];
        for (int i = 0; i < permits.Length; i++)
            permits[i] = new(response.Expiration, nonces[i], endorsements[i].ToToken(blinding[i].Invert()));
        return permits;
    }

    /// <summary>Serializes the private request context in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write((ulong)nonces.Length);
        foreach (var nonce in nonces)
            writer.Write(nonce);
        writer.Write((ulong)blinding.Length);
        foreach (var scalar in blinding)
            writer.Write(scalar);
        Request.WritePoints(writer);
    });

    /// <summary>Deserializes a donation permit request context.</summary>
    public static DonationPermitRequestContext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var nonces = new byte[reader.Length(32)][];
        for (int i = 0; i < nonces.Length; i++)
            nonces[i] = reader.Take(32).ToArray();
        var blinding = new Scalar[reader.Length(Scalar.EncodedSize)];
        for (int i = 0; i < blinding.Length; i++)
            blinding[i] = reader.Scalar();
        var points = DonationPermitRequest.ReadPoints(ref reader);
        reader.Finish();
        if (nonces.Length != blinding.Length || nonces.Length != points.Length)
            throw new FormatException("Inconsistent donation permit context lengths.");
        return new(nonces, blinding, points);
    }
}

/// <summary>A server-issued batch of blinded donation permits and its issuance proof.</summary>
public sealed class DonationPermitResponse
{
    private DonationPermitResponse(EndorsementResponse endorsements, ulong expiration) =>
        (Endorsements, Expiration) = (endorsements, expiration);

    internal EndorsementResponse Endorsements { get; }

    /// <summary>The batch expiration in Unix epoch seconds.</summary>
    public ulong Expiration { get; }

    /// <summary>Returns the default day-aligned expiration given the current Unix time.</summary>
    public static ulong DefaultExpiration(ulong currentTime) => EndorsementExpiration.Default(currentTime);

    /// <summary>Issues the requested blinded permits using 32 bytes of fresh randomness.</summary>
    public static DonationPermitResponse Issue(DonationPermitRequest request, DonationPermitDerivedKeyPair key,
        ReadOnlySpan<byte> randomness) => new(EndorsementResponse.Issue(request.Blinded, key.Key, randomness), key.Expiration);

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Endorsements.Write(writer);
        writer.Write(Expiration);
    });

    /// <summary>Deserializes a donation permit response.</summary>
    public static DonationPermitResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new DonationPermitResponse(EndorsementResponse.Read(ref reader), reader.UInt64());
        reader.Finish();
        return result;
    }
}

/// <summary>An issued donation permit that can be redeemed by its holder.</summary>
public sealed class DonationPermit
{
    private readonly byte[] nonce;
    private readonly byte[] token;

    internal DonationPermit(ulong expiration, byte[] nonce, byte[] token) => (Expiration, this.nonce, this.token) = (expiration, nonce, token);

    /// <summary>The permit expiration in Unix epoch seconds.</summary>
    public ulong Expiration { get; }

    /// <summary>Returns the 32-byte identifier for the server to record in its spent-permit set.</summary>
    public byte[] GetSpendId() => (byte[])nonce.Clone();

    /// <summary>Verifies the permit's authentication and time window. The caller must enforce single use.</summary>
    public bool Verify(DonationPermitDerivedKeyPair key, ulong currentTime) =>
        Expiration == key.Expiration && EndorsementExpiration.IsValid(Expiration, currentTime) && key.Key.Verify(NoncePoint(nonce), token);

    /// <summary>Serializes the permit in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(Expiration);
        writer.Write(nonce);
        writer.WriteVector(token);
    });

    /// <summary>Deserializes a donation permit.</summary>
    public static DonationPermit Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new DonationPermit(reader.UInt64(), reader.Take(32).ToArray(), reader.ByteVector());
        reader.Finish();
        return result;
    }

    internal static RistrettoPoint NoncePoint(ReadOnlySpan<byte> nonce)
    {
        using var sho = ZkGroupSho.Create("20260611_Signal_DonationPermitEndorsement_NonceToPoint"u8, nonce);
        return sho.GetPoint();
    }
}
