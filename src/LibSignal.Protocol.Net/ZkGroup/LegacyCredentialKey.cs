// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/crypto/credentials.rs (libsignal v0.110.0).

#nullable enable

using System.IO;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

internal sealed record LegacyPublicKey(RistrettoPoint CW, RistrettoPoint I)
{
    internal void Write(BinaryWriter writer)
    {
        writer.Write(CW);
        writer.Write(I);
    }

    internal static LegacyPublicKey Read(ref BincodeReader reader) => new(reader.Point(), reader.Point());
}

internal sealed record LegacyCredentialKey(Scalar W, Scalar WPrime, RistrettoPoint WPoint, Scalar X0, Scalar X1,
    Scalar[] Y, LegacyPublicKey Public)
{
    internal static LegacyCredentialKey Generate(ShoApi sho, int slots, int attributes)
    {
        var w = sho.GetScalar();
        var wPoint = w * LegacySystem.Gw;
        var wPrime = sho.GetScalar();
        var x0 = sho.GetScalar();
        var x1 = sho.GetScalar();
        var y = new Scalar[slots];
        for (int i = 0; i < slots; i++)
            y[i] = sho.GetScalar();

        var cw = wPoint + wPrime * LegacySystem.GwPrime;
        var commitment = LegacySystem.Gv - x0 * LegacySystem.Gx0 - x1 * LegacySystem.Gx1;
        for (int i = 0; i < attributes; i++)
            commitment -= y[i] * LegacySystem.Gy[i];
        return new(w, wPrime, wPoint, x0, x1, y, new(cw, commitment));
    }

    internal Credential ComputeCredential(RistrettoPoint[] attributes, ShoApi sho)
    {
        var t = sho.GetScalar();
        var u = sho.GetPoint();
        var v = WPoint + (X0 + X1 * t) * u;
        for (int i = 0; i < attributes.Length; i++)
            v += Y[i] * attributes[i];
        return new(t, u, v);
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(W);
        writer.Write(WPrime);
        writer.Write(WPoint);
        writer.Write(X0);
        writer.Write(X1);
        foreach (var scalar in Y)
            writer.Write(scalar);
        Public.Write(writer);
    }

    internal static LegacyCredentialKey Read(ref BincodeReader reader, int slots)
    {
        var w = reader.Scalar();
        var wPrime = reader.Scalar();
        var wPoint = reader.Point();
        var x0 = reader.Scalar();
        var x1 = reader.Scalar();
        var y = new Scalar[slots];
        for (int i = 0; i < y.Length; i++)
            y[i] = reader.Scalar();
        return new(w, wPrime, wPoint, x0, x1, y, LegacyPublicKey.Read(ref reader));
    }
}

internal static class LegacySystem
{
    internal static readonly RistrettoPoint Gw, GwPrime, Gx0, Gx1, Gv, Gz;
    internal static readonly RistrettoPoint[] Gy = new RistrettoPoint[6], Gm = new RistrettoPoint[5];

    static LegacySystem()
    {
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20200424_Constant_Credentials_SystemParams_Generate"u8, []);
        Gw = sho.GetPoint();
        GwPrime = sho.GetPoint();
        Gx0 = sho.GetPoint();
        Gx1 = sho.GetPoint();
        for (int i = 0; i < 4; i++)
            Gy[i] = sho.GetPoint();
        for (int i = 0; i < 4; i++)
            Gm[i] = sho.GetPoint();
        Gv = sho.GetPoint();
        Gz = sho.GetPoint();
        Gy[4] = sho.GetPoint();
        Gy[5] = sho.GetPoint();
        Gm[4] = sho.GetPoint();
    }
}
