// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/crypto/proofs.rs, rust/zkgroup/src/crypto/credentials.rs and rust/zkgroup/src/crypto/timestamp_struct.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

internal sealed record LegacyBlindedCredential(Scalar T, RistrettoPoint U, RistrettoPoint S1, RistrettoPoint S2)
{
    internal static LegacyBlindedCredential Read(ref BincodeReader reader) =>
        new(reader.Scalar(), reader.Point(), reader.Point(), reader.Point());

    internal void Write(BinaryWriter writer)
    {
        writer.Write(T);
        writer.Write(U);
        writer.Write(S1);
        writer.Write(S2);
    }

    internal Credential Open(Scalar blindingKey) => new(T, U, S2 - blindingKey * S1);
}

internal sealed record LegacyPresentationProof(RistrettoPoint Cx0, RistrettoPoint Cx1, RistrettoPoint[] Cy,
    RistrettoPoint Cv, byte[] Proof)
{
    internal static LegacyPresentationProof Read(ref BincodeReader reader, int count)
    {
        var cx0 = reader.Point();
        var cx1 = reader.Point();
        var cy = new RistrettoPoint[count];
        for (int i = 0; i < count; i++)
            cy[i] = reader.Point();
        return new(cx0, cx1, cy, reader.Point(), reader.ByteVector());
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(Cx0);
        writer.Write(Cx1);
        foreach (var point in Cy)
            writer.Write(point);
        writer.Write(Cv);
        writer.WriteVector(Proof);
    }

    internal Dictionary<string, RistrettoPoint> CorePoints(RistrettoPoint z, RistrettoPoint publicI) =>
        new(StringComparer.Ordinal)
        {
            ["Z"] = z, ["I"] = publicI, ["C_x0"] = Cx0, ["C_x1"] = Cx1,
            ["G_x0"] = LegacySystem.Gx0, ["G_x1"] = LegacySystem.Gx1,
        };

    internal RistrettoPoint ComputeZ(LegacyCredentialKey key, ReadOnlySpan<RistrettoPoint> attributes)
    {
        var z = Cv - key.WPoint - key.X0 * Cx0 - key.X1 * Cx1;
        for (int i = 0; i < Cy.Length; i++)
            z -= key.Y[i] * (Cy[i] + attributes[i]);
        return z;
    }
}

internal static class LegacyProofs
{
    internal static Dictionary<string, Scalar> IssuanceScalars(LegacyCredentialKey key, Scalar rPrime, int count)
    {
        var scalars = new Dictionary<string, Scalar>(StringComparer.Ordinal)
        {
            ["w"] = key.W, ["wprime"] = key.WPrime, ["x0"] = key.X0, ["x1"] = key.X1, ["rprime"] = rPrime,
        };
        for (int i = 0; i < count; i++)
            scalars.Add($"y{i + 1}", key.Y[i]);
        return scalars;
    }

    internal static Dictionary<string, RistrettoPoint> IssuancePoints(LegacyPublicKey key, RistrettoPoint blindingKey,
        LegacyBlindedCredential credential, int count)
    {
        var points = new Dictionary<string, RistrettoPoint>(StringComparer.Ordinal)
        {
            ["C_W"] = key.CW, ["G_w"] = LegacySystem.Gw, ["G_wprime"] = LegacySystem.GwPrime,
            ["G_V-I"] = LegacySystem.Gv - key.I, ["G_x0"] = LegacySystem.Gx0, ["G_x1"] = LegacySystem.Gx1,
            ["S1"] = credential.S1, ["S2"] = credential.S2, ["Y"] = blindingKey,
            ["U"] = credential.U, ["tU"] = credential.T * credential.U,
        };
        for (int i = 0; i < count; i++)
            points.Add($"G_y{i + 1}", LegacySystem.Gy[i]);
        return points;
    }

    internal static RistrettoPoint ExpirationPoint(ulong expirationTime)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, expirationTime);
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20220524_Timestamp_Calc_m"u8, bytes);
        return sho.GetScalar() * LegacySystem.Gm[4];
    }
}
