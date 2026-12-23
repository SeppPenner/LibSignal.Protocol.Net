// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/presentation.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;

namespace LibSignal.ZkCredential;

/// <summary>A randomized proof of possession of an issued credential.</summary>
public sealed class PresentationProof
{
    internal PresentationProof(RistrettoPoint cx0, RistrettoPoint cx1, RistrettoPoint cv, RistrettoPoint[] cy, byte[] proof) =>
        (Cx0, Cx1, Cv, Cy, Proof) = (cx0, cx1, cv, cy, proof);

    internal RistrettoPoint Cx0 { get; }
    internal RistrettoPoint Cx1 { get; }
    internal RistrettoPoint Cv { get; }
    internal RistrettoPoint[] Cy { get; }
    internal byte[] Proof { get; }

    /// <summary>Serializes the presentation proof in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes a presentation proof in libsignal bincode format.</summary>
    public static PresentationProof Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var proof = Read(ref reader);
        reader.Finish();
        return proof;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(Cx0);
        writer.Write(Cx1);
        writer.Write(Cv);
        writer.Write((ulong)Cy.Length);
        foreach (var point in Cy)
            writer.Write(point);
        writer.WriteVector(Proof);
    }

    internal static PresentationProof Read(ref BincodeReader reader)
    {
        var cx0 = reader.Point();
        var cx1 = reader.Point();
        var cv = reader.Point();
        int count = reader.Length(RistrettoPoint.EncodedSize);
        if (count > CredentialSystem.AttributeCount)
            throw new FormatException("Too many presentation commitments.");
        var cy = new RistrettoPoint[count];
        for (int i = 0; i < count; i++)
            cy[i] = reader.Point();
        return new(cx0, cx1, cv, cy, reader.ByteVector());
    }
}

/// <summary>Creates randomized presentations of credentials.</summary>
public sealed class PresentationProofBuilder
{
    private readonly PresentationLayout layout;
    private readonly Dictionary<string, AttributeKeyPair> keys = new(StringComparer.Ordinal);

    /// <summary>Creates a builder for a credential presentation with an optional authenticated message.</summary>
    public PresentationProofBuilder(ReadOnlySpan<byte> authenticatedMessage = default) => layout = new(authenticatedMessage);

    /// <summary>Adds an attribute to present in encrypted form under the specified verification key.</summary>
    public PresentationProofBuilder AddAttribute(AttributePoints attribute, AttributeKeyPair key)
    {
        AddEncrypted(attribute, key, key.PublicKey);
        return this;
    }

    /// <summary>Adds an encrypted attribute without binding the presentation to a public encryption key.</summary>
    public PresentationProofBuilder AddAttributeWithoutVerifiedKey(AttributePoints attribute, AttributeKeyPair key)
    {
        AddEncrypted(attribute, key, null);
        return this;
    }

    private void AddEncrypted(AttributePoints attribute, AttributeKeyPair key, AttributePublicKey? publicKey)
    {
        string id = key.PublicKey.Domain.Id;
        if (keys.TryGetValue(id, out var previous) && (key.First != previous.First || key.Second != previous.Second))
            throw new ArgumentException("An encryption domain must use a consistent key throughout a presentation.", nameof(key));
        layout.AddEncrypted(attribute, id, publicKey);
        keys[id] = key;
    }

    /// <summary>Reserves one slot for an attribute that the verifier will supply in cleartext.</summary>
    public PresentationProofBuilder AddRevealedAttribute()
    {
        layout.AddRevealed(RistrettoPoint.Identity);
        return this;
    }

    /// <summary>Creates a presentation proof using fresh 32-byte randomness.</summary>
    public PresentationProof Present(CredentialPublicKey key, Credential credential, ReadOnlySpan<byte> randomness,
        CredentialMode mode = CredentialMode.Standard)
    {
        CredentialSystem.CheckCount(layout.Count);
        using var sho = ShoExtensions.Seeded("Signal_ZKCredential_Presentation_20230410"u8, randomness);
        var z = sho.GetScalar();
        var cy = new RistrettoPoint[layout.Count];
        for (int i = 0; i < cy.Length; i++)
            cy[i] = z * CredentialSystem.Gy[i] + layout.Points[i];

        var cx0 = z * CredentialSystem.Gx0 + credential.U;
        var cx1 = z * CredentialSystem.Gx1 + credential.T * credential.U;
        var cv = z * CredentialSystem.Gv + credential.V;
        var publicI = key.I(layout.Count);
        var scalars = new Dictionary<string, Scalar>(StringComparer.Ordinal)
        {
            ["z"] = z, ["t"] = credential.T, ["z0"] = -z * credential.T,
        };
        foreach (var (id, encryptionKey) in keys)
        {
            scalars.Add($"a1_{id}", encryptionKey.First);
            scalars.Add($"a2_{id}", encryptionKey.Second);
            scalars.Add($"z1_{id}", -z * encryptionKey.First);
        }

        var points = layout.PointArguments(publicI, cx0, cx1, cy);
        points.Add("Z", z * publicI);
        var extra = new List<RistrettoPoint>();
        foreach (var attribute in layout.Attributes)
        {
            int first = attribute.First, second = attribute.Second;
            points.Add($"C_y{first}", cy[first]);
            if (attribute.KeyId is not null)
            {
                var ciphertext = keys[attribute.KeyId].Encrypt(new(layout.Points[first], layout.Points[second]));
                PresentationLayout.AddCiphertextPoints(points, extra, cy, first, second, ciphertext.First, ciphertext.Second);
            }
        }

        var proof = layout.MakeStatement().Prove(scalars, points, layout.AuthenticatedMessage(extra, mode),
            sho.SqueezeAndRatchet(32));
        return new(cx0, cx1, cv, cy, proof);
    }
}

/// <summary>Verifies credential presentations against public, encrypted and revealed attributes.</summary>
public sealed class PresentationProofVerifier : IDisposable
{
    private readonly PresentationLayout layout;
    private readonly ShoHmacSha256 publicAttributes;

    /// <summary>Creates a verifier for a credential type and an optional authenticated message.</summary>
    public PresentationProofVerifier(ReadOnlySpan<byte> label, ReadOnlySpan<byte> authenticatedMessage = default)
    {
        layout = new(authenticatedMessage);
        publicAttributes = new(label);
    }

    /// <summary>Adds a public attribute as bytes.</summary>
    public PresentationProofVerifier AddPublicAttribute(ReadOnlySpan<byte> attribute)
    {
        publicAttributes.AbsorbAndRatchet(attribute);
        return this;
    }

    /// <summary>Adds a public 64-bit integer in big-endian byte order.</summary>
    public PresentationProofVerifier AddPublicAttribute(ulong attribute)
    {
        publicAttributes.AbsorbUInt64(attribute);
        return this;
    }

    /// <summary>Adds a ciphertext and the public key for its encryption domain.</summary>
    public PresentationProofVerifier AddAttribute(AttributePoints ciphertext, AttributePublicKey key)
    {
        layout.AddEncrypted(ciphertext, key.Domain.Id, key);
        return this;
    }

    /// <summary>Adds a ciphertext checked for consistent encryption under an unspecified key in this domain.</summary>
    public PresentationProofVerifier AddAttributeWithoutVerifiedKey(AttributePoints ciphertext, string domainId)
    {
        layout.AddEncrypted(ciphertext, domainId, null);
        return this;
    }

    /// <summary>Adds a cleartext attribute that was blinded during issuance.</summary>
    public PresentationProofVerifier AddRevealedAttribute(RistrettoPoint attribute)
    {
        layout.AddRevealed(attribute);
        return this;
    }

    /// <summary>Checks that the presentation proves possession of a credential for the accumulated attributes.</summary>
    public bool Verify(CredentialKeyPair key, PresentationProof proof)
    {
        CredentialSystem.CheckCount(layout.Count);
        if (layout.Count != proof.Cy.Length)
            return false;

        using var sho = publicAttributes.Clone();
        var cy = proof.Cy;
        var y0 = key.Y(0, cy.Length);
        var z = proof.Cv - key.WPoint - key.X0 * proof.Cx0 - key.X1 * proof.Cx1 - y0 * sho.GetPoint();
        for (int i = 0; i < cy.Length; i++)
            z -= key.Y(i, cy.Length) * cy[i];

        var points = layout.PointArguments(key.PublicKey.I(layout.Count), proof.Cx0, proof.Cx1, cy);
        var extra = new List<RistrettoPoint>();
        foreach (var attribute in layout.Attributes)
        {
            int first = attribute.First, second = attribute.Second;
            points.Add($"C_y{first}", cy[first]);
            if (attribute.KeyId is not null)
                PresentationLayout.AddCiphertextPoints(points, extra, cy, first, second, layout.Points[first], layout.Points[second]);
            else
                z -= key.Y(first, cy.Length) * layout.Points[first];
        }

        points.Add("Z", z);
        return layout.MakeStatement().Verify(proof.Proof, points, layout.AuthenticatedMessage(extra, key.Mode));
    }

    /// <inheritdoc/>
    public void Dispose() => publicAttributes.Dispose();
}

internal sealed class PresentationLayout(ReadOnlySpan<byte> authenticatedMessage)
{
    internal sealed record Attribute(int First, int Second, string? KeyId);
    private sealed record KeyRegistration(string Id, AttributePublicKey? PublicKey);

    private readonly byte[] message = authenticatedMessage.ToArray();
    private readonly List<KeyRegistration> keys = [];
    internal List<Attribute> Attributes { get; } = [];
    internal List<RistrettoPoint> Points { get; } = [RistrettoPoint.Identity];
    internal int Count => Points.Count;

    internal void AddEncrypted(AttributePoints points, string id, AttributePublicKey? key)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        CredentialSystem.CheckCount(Count + 2);
        int existing = keys.FindIndex(item => item.Id == id);
        if (existing < 0)
            keys.Add(new(id, key));
        else if (!Equivalent(keys[existing].PublicKey, key))
            throw new ArgumentException("An encryption domain must use a consistent public key throughout a presentation.", nameof(key));
        Attributes.Add(new(Count, Count + 1, id));
        Points.Add(points.First);
        Points.Add(points.Second);
    }

    private static bool Equivalent(AttributePublicKey? first, AttributePublicKey? second)
    {
        if (first is null || second is null)
            return first is null && second is null;
        return first.Point == second.Point && first.Domain.FirstGenerator == second.Domain.FirstGenerator &&
            first.Domain.SecondGenerator == second.Domain.SecondGenerator;
    }

    internal void AddRevealed(RistrettoPoint point)
    {
        CredentialSystem.CheckCount(Count + 1);
        Attributes.Add(new(Count, Count, null));
        Points.Add(point);
    }

    internal Statement MakeStatement()
    {
        var statement = new Statement();
        statement.Add("Z", ("z", "I"));
        statement.Add("C_x1", ("t", "C_x0"), ("z0", "G_x0"), ("z", "G_x1"));
        foreach (var (id, key) in keys)
        {
            statement.Add("0", ($"z1_{id}", "I"), ($"a1_{id}", "Z"));
            if (key is not null)
                statement.Add($"A_{id}", ($"a1_{id}", $"G_a1_{id}"), ($"a2_{id}", $"G_a2_{id}"));
        }
        foreach (var (first, second, id) in Attributes)
        {
            if (id is null)
            {
                statement.Add($"C_y{first}", ("z", $"G_y{first}"));
                continue;
            }

            statement.Add($"E_A{first}", ($"a1_{id}", $"C_y{first}"), ($"z1_{id}", $"G_y{first}"));
            statement.Add($"C_y{second}-E_A{second}", ("z", $"G_y{second}"), ($"a2_{id}", $"-E_A{first}"));
        }
        statement.Add("C_y0", ("z", "G_y0"));
        return statement;
    }

    internal Dictionary<string, RistrettoPoint> PointArguments(RistrettoPoint publicI, RistrettoPoint cx0,
        RistrettoPoint cx1, RistrettoPoint[] cy)
    {
        var points = new Dictionary<string, RistrettoPoint>(StringComparer.Ordinal)
        {
            ["I"] = publicI, ["C_x0"] = cx0, ["C_x1"] = cx1,
            ["G_x0"] = CredentialSystem.Gx0, ["G_x1"] = CredentialSystem.Gx1,
            ["C_y0"] = cy[0],
        };
        if (keys.Count != 0)
            points.Add("0", RistrettoPoint.Identity);
        foreach (var (id, key) in keys)
        {
            if (key is null)
                continue;
            points.Add($"G_a1_{id}", key.Domain.FirstGenerator);
            points.Add($"G_a2_{id}", key.Domain.SecondGenerator);
            points.Add($"A_{id}", key.Point);
        }
        for (int i = 0; i < Count; i++)
            points.Add($"G_y{i}", CredentialSystem.Gy[i]);
        return points;
    }

    internal static void AddCiphertextPoints(Dictionary<string, RistrettoPoint> points, List<RistrettoPoint> extra,
        RistrettoPoint[] cy, int first, int second, RistrettoPoint e1, RistrettoPoint e2)
    {
        points.Add($"E_A{first}", e1);
        points.Add($"-E_A{first}", -e1);
        points.Add($"C_y{second}-E_A{second}", cy[second] - e2);
        extra.Add(cy[second]);
        extra.Add(e2);
    }

    internal byte[] AuthenticatedMessage(List<RistrettoPoint> extra, CredentialMode mode)
    {
        if (mode == CredentialMode.Legacy)
            return message;
        if (mode != CredentialMode.Standard)
            throw new ArgumentOutOfRangeException(nameof(mode));

        var points = new List<RistrettoPoint>(keys.Count + extra.Count);
        foreach (var registration in keys)
        {
            if (registration.PublicKey is not null)
                points.Add(registration.PublicKey.Point);
        }
        points.AddRange(extra);
        if (message.Length == 0 && points.Count == 0)
            return [];

        var result = new byte[checked(4 + message.Length + RistrettoPoint.EncodedSize * points.Count)];
        BinaryPrimitives.WriteUInt32BigEndian(result, (uint)message.Length);
        message.CopyTo(result, 4);
        int offset = 4 + message.Length;
        foreach (var point in points)
        {
            point.Encode(result.AsSpan(offset));
            offset += RistrettoPoint.EncodedSize;
        }
        return result;
    }
}
