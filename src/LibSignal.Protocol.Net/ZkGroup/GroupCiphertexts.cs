// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/groups/uuid_ciphertext.rs and rust/zkgroup/src/api/groups/profile_key_ciphertext.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>An encrypted ACI or PNI in a group or call link.</summary>
public sealed class UuidCiphertext
{
    internal UuidCiphertext(AttributePoints points) => Points = points;
    internal AttributePoints Points { get; }

    /// <summary>Serializes this ciphertext in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes an encrypted service ID in libsignal bincode format.</summary>
    public static UuidCiphertext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var ciphertext = Read(ref reader);
        reader.Finish();
        return ciphertext;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write((byte)0);
        Points.Write(writer);
    }

    internal static UuidCiphertext Read(ref BincodeReader reader)
    {
        reader.Version(0);
        return new(AttributePoints.Read(ref reader));
    }
}

/// <summary>An encrypted member profile key in a Signal group.</summary>
public sealed class ProfileKeyCiphertext
{
    internal ProfileKeyCiphertext(AttributePoints points) => Points = points;
    internal AttributePoints Points { get; }

    /// <summary>Serializes this ciphertext in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(Write);

    /// <summary>Deserializes an encrypted profile key in libsignal bincode format.</summary>
    public static ProfileKeyCiphertext Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        var ciphertext = Read(ref reader);
        reader.Finish();
        return ciphertext;
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write((byte)0);
        Points.Write(writer);
    }

    internal static ProfileKeyCiphertext Read(ref BincodeReader reader)
    {
        reader.Version(0);
        return new(AttributePoints.Read(ref reader));
    }
}
