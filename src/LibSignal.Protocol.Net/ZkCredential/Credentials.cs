// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkcredential/src/credentials.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;

namespace LibSignal.ZkCredential;

/// <summary>The issuance and presentation transcript rules associated with a key pair.</summary>
public enum CredentialMode
{
    /// <summary>Uses the standard per-arity slot-zero coefficient and presentation domain.</summary>
    Standard,
    /// <summary>Uses the legacy coefficient and presentation domain for existing credentials.</summary>
    Legacy,
}

/// <summary>A credential issued over an ordered set of attributes.</summary>
public sealed class Credential
{
    internal Credential(Scalar t, RistrettoPoint u, RistrettoPoint v) => (T, U, V) = (t, u, v);

    internal Scalar T { get; }
    internal RistrettoPoint U { get; }
    internal RistrettoPoint V { get; }

    /// <summary>Serializes the credential in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes a credential in libsignal bincode format.</summary>
    public static Credential Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var credential = Read(ref reader);
        reader.Finish();
        return credential;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(T);
        writer.Write(U);
        writer.Write(V);
    }

    internal static Credential Read(ref BincodeReader reader) => new(reader.Scalar(), reader.Point(), reader.Point());
}

/// <summary>The public credential key used to receive credentials and create presentations.</summary>
public sealed class CredentialPublicKey
{
    private readonly RistrettoPoint[] commitments;
    internal RistrettoPoint CW { get; }

    internal CredentialPublicKey(RistrettoPoint cw, RistrettoPoint[] commitments) =>
        (CW, this.commitments) = (cw, commitments);

    internal RistrettoPoint I(int count) => commitments[count - 2];

    /// <summary>Serializes the public key in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes a public key in libsignal bincode format.</summary>
    public static CredentialPublicKey Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var key = Read(ref reader);
        reader.Finish();
        return key;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(CW);
        foreach (var point in commitments)
            writer.Write(point);
    }

    internal static CredentialPublicKey Read(ref BincodeReader reader)
    {
        var cw = reader.Point();
        var commitments = new RistrettoPoint[CredentialSystem.AttributeCount - 1];
        for (int i = 0; i < commitments.Length; i++)
            commitments[i] = reader.Point();
        return new(cw, commitments);
    }
}

/// <summary>A key pair used to issue credentials and verify presentations.</summary>
public sealed class CredentialKeyPair
{
    private readonly Scalar[] y;

    private CredentialKeyPair(Scalar w, Scalar wPrime, RistrettoPoint wPoint, Scalar x0, Scalar x1,
        Scalar[] y, CredentialMode mode)
    {
        if (mode is not CredentialMode.Standard and not CredentialMode.Legacy)
            throw new ArgumentOutOfRangeException(nameof(mode));
        (W, WPrime, WPoint, X0, X1, this.y, Mode) = (w, wPrime, wPoint, x0, x1, y, mode);
        PublicKey = DerivePublicKey();
    }

    internal Scalar W { get; }
    internal Scalar WPrime { get; }
    internal Scalar X0 { get; }
    internal Scalar X1 { get; }
    internal RistrettoPoint WPoint { get; }

    /// <summary>The transcript rules used by this key pair for its lifetime.</summary>
    public CredentialMode Mode { get; }

    /// <summary>The public key corresponding to this key pair.</summary>
    public CredentialPublicKey PublicKey { get; }

    /// <summary>Generates a credential key pair from 32 bytes of randomness.</summary>
    public static CredentialKeyPair Generate(ReadOnlySpan<byte> randomness, CredentialMode mode = CredentialMode.Standard)
    {
        using var sho = ShoExtensions.Seeded("Signal_ZKCredential_CredentialPrivateKey_generate_20230410"u8, randomness);
        var w = sho.GetScalar();
        var wPrime = sho.GetScalar();
        var x0 = sho.GetScalar();
        var x1 = sho.GetScalar();
        var y = new Scalar[CredentialSystem.AttributeCount];
        for (int i = 0; i < y.Length; i++)
            y[i] = sho.GetScalar();
        return new(w, wPrime, w * CredentialSystem.Gw, x0, x1, y, mode);
    }

    /// <summary>Serializes the private key in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes a private key with the same mode it was generated in.</summary>
    public static CredentialKeyPair Deserialize(ReadOnlySpan<byte> bytes, CredentialMode mode = CredentialMode.Standard)
    {
        var reader = new BincodeReader(bytes);
        var key = Read(ref reader, mode);
        reader.Finish();
        return key;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(W);
        writer.Write(WPrime);
        writer.Write(WPoint);
        writer.Write(X0);
        writer.Write(X1);
        foreach (var scalar in y)
            writer.Write(scalar);
    }

    internal static CredentialKeyPair Read(ref BincodeReader reader, CredentialMode mode)
    {
        var w = reader.Scalar();
        var wPrime = reader.Scalar();
        var wPoint = reader.Point();
        var x0 = reader.Scalar();
        var x1 = reader.Scalar();
        var y = new Scalar[CredentialSystem.AttributeCount];
        for (int i = 0; i < y.Length; i++)
            y[i] = reader.Scalar();
        return new(w, wPrime, wPoint, x0, x1, y, mode);
    }

    internal Scalar Y(int index, int totalCount)
    {
        if (index != 0 || totalCount == 2 || Mode == CredentialMode.Legacy)
            return y[index];

        using var sho = new ShoHmacSha256("Signal_ZKCredential_SlotZeroBlinding_20260805"u8);
        sho.AbsorbAndRatchet(y[0].ToBytes());
        sho.AbsorbUInt64((ulong)totalCount);
        return sho.GetScalar();
    }

    internal Credential ComputeCredential(RistrettoPoint[] clearAttributes, int totalCount, ShoApi sho)
    {
        var t = sho.GetScalar();
        var u = sho.GetPoint();
        var v = WPoint + (X0 + X1 * t) * u;
        for (int i = 0; i < clearAttributes.Length; i++)
            v += Y(i, totalCount) * clearAttributes[i];
        return new(t, u, v);
    }

    private CredentialPublicKey DerivePublicKey()
    {
        var cw = WPoint + WPrime * CredentialSystem.GwPrime;
        var partial = CredentialSystem.Gv - X0 * CredentialSystem.Gx0 - X1 * CredentialSystem.Gx1;
        var commitments = new RistrettoPoint[CredentialSystem.AttributeCount - 1];
        for (int i = 1; i < CredentialSystem.AttributeCount; i++)
        {
            partial -= y[i] * CredentialSystem.Gy[i];
            commitments[i - 1] = partial - Y(0, i + 1) * CredentialSystem.Gy[0];
        }
        return new(cw, commitments);
    }
}

internal static class CredentialSystem
{
    internal const int AttributeCount = 7;

    internal static readonly RistrettoPoint Gw, GwPrime, Gx0, Gx1, Gv, Gz;
    internal static readonly RistrettoPoint[] Gy = new RistrettoPoint[AttributeCount];

    static CredentialSystem()
    {
        using var sho = new ShoSha256("Signal_ZKCredential_ConstantSystemParams_generate_20230410"u8);
        Gw = sho.GetPoint();
        GwPrime = sho.GetPoint();
        Gx0 = sho.GetPoint();
        Gx1 = sho.GetPoint();
        Gv = sho.GetPoint();
        Gz = sho.GetPoint();
        for (int i = 0; i < Gy.Length; i++)
            Gy[i] = sho.GetPoint();
    }

    internal static void CheckCount(int count)
    {
        if (count is < 2 or > AttributeCount)
            throw new InvalidOperationException("Credentials require between two and seven attribute points.");
    }
}
