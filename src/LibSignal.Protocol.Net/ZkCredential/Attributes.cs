// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/attributes.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;

namespace LibSignal.ZkCredential;

/// <summary>A credential attribute represented by a pair of Ristretto points.</summary>
/// <param name="First">The first point.</param>
/// <param name="Second">The second point.</param>
public sealed record AttributePoints(RistrettoPoint First, RistrettoPoint Second)
{
    internal void Write(BinaryWriter writer)
    {
        writer.Write(First);
        writer.Write(Second);
    }

    internal static AttributePoints Read(ref BincodeReader reader) => new(reader.Point(), reader.Point());
}

/// <summary>Domain separation and generators for verifiable attribute encryption.</summary>
public sealed class AttributeDomain
{
    /// <summary>Creates a domain with the specified unique identifier and two generators.</summary>
    public AttributeDomain(string id, RistrettoPoint firstGenerator, RistrettoPoint secondGenerator)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        Id = id;
        FirstGenerator = firstGenerator;
        SecondGenerator = secondGenerator;
    }

    /// <summary>The unique protocol identifier for this domain.</summary>
    public string Id { get; }

    /// <summary>The generator for the first key scalar.</summary>
    public RistrettoPoint FirstGenerator { get; }

    /// <summary>The generator for the second key scalar.</summary>
    public RistrettoPoint SecondGenerator { get; }

    /// <summary>Derives the default generators from the domain identifier.</summary>
    public static AttributeDomain Derive(string id)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        using var sho = new ShoHmacSha256("Signal_ZKCredential_Domain_20231011"u8);
        sho.AbsorbAndRatchet(Encoding.UTF8.GetBytes(id));
        return new(id, sho.GetPoint(), sho.GetPoint());
    }
}

/// <summary>A public key bound to a verifiable attribute encryption domain.</summary>
/// <param name="Domain">The attribute encryption domain.</param>
/// <param name="Point">The commitment to the two private scalars.</param>
public sealed record AttributePublicKey(AttributeDomain Domain, RistrettoPoint Point);

/// <summary>A private and public key for verifiable attribute encryption.</summary>
public sealed class AttributeKeyPair
{
    internal AttributeKeyPair(Scalar first, Scalar second, AttributePublicKey publicKey) =>
        (First, Second, PublicKey) = (first, second, publicKey);

    /// <summary>The first private scalar.</summary>
    public Scalar First { get; }

    /// <summary>The second private scalar.</summary>
    public Scalar Second { get; }

    /// <summary>The key used to verify presentations of attributes encrypted with this key.</summary>
    public AttributePublicKey PublicKey { get; }

    /// <summary>Derives a key pair by drawing two scalars from the transcript.</summary>
    public static AttributeKeyPair Derive(AttributeDomain domain, ShoApi sho) =>
        FromScalars(domain, sho.GetScalar(), sho.GetScalar());

    /// <summary>Derives the inverse encryption key in the specified distinct domain.</summary>
    public AttributeKeyPair Invert(AttributeDomain inverseDomain)
    {
        if (inverseDomain.Id == PublicKey.Domain.Id)
            throw new ArgumentException("Use a distinct domain for an inverse key.", nameof(inverseDomain));
        return FromScalars(inverseDomain, First.Invert(), -(First * Second));
    }

    /// <summary>Encrypts both points of a credential attribute.</summary>
    public AttributePoints Encrypt(AttributePoints attribute)
    {
        var encryptedFirst = First * attribute.First;
        return new(encryptedFirst, Second * encryptedFirst + attribute.Second);
    }

    /// <summary>Recovers the second point. The caller must validate the recovered plaintext against the first point.</summary>
    public RistrettoPoint DecryptSecondPoint(AttributePoints ciphertext)
    {
        if (ciphertext.First == RistrettoPoint.BasePoint)
            throw new CryptographicException("Invalid attribute ciphertext.");
        return ciphertext.Second - Second * ciphertext.First;
    }

    private static AttributeKeyPair FromScalars(AttributeDomain domain, Scalar first, Scalar second) =>
        new(first, second, new(domain, RistrettoPoint.MultiscalarMultiply([first, second],
            [domain.FirstGenerator, domain.SecondGenerator])));

    internal static AttributeKeyPair Read(ref BincodeReader reader, AttributeDomain domain) =>
        new(reader.Scalar(), reader.Scalar(), new(domain, reader.Point()));

    internal void Write(BinaryWriter writer)
    {
        writer.Write(First);
        writer.Write(Second);
        writer.Write(PublicKey.Point);
    }
}
