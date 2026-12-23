// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/generic_server_params.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

/// <summary>Secret server parameters for the generic zkcredential-based protocols.</summary>
public sealed class GenericServerSecretParams
{
    private GenericServerSecretParams(byte version, CredentialKeyPair key) => (Version, Key) = (version, key);

    internal CredentialKeyPair Key { get; }

    /// <summary>The format version, zero for legacy parameters or one for standard parameters.</summary>
    public byte Version { get; }

    /// <summary>Generates standard parameters with the system CSPRNG.</summary>
    public static GenericServerSecretParams Generate() => Generate(RandomNumberGenerator.GetBytes(32));

    /// <summary>Generates parameters from 32 bytes of randomness for the requested credential mode.</summary>
    public static GenericServerSecretParams Generate(ReadOnlySpan<byte> randomness, CredentialMode mode = CredentialMode.Standard)
    {
        var key = CredentialKeyPair.Generate(randomness, mode);
        return new(mode == CredentialMode.Legacy ? (byte)0 : (byte)1, key);
    }

    /// <summary>Returns the corresponding public parameters.</summary>
    public GenericServerPublicParams GetPublicParams() => new(Version, Key.PublicKey);

    /// <summary>Serializes the secret parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(Version);
        Key.Write(writer);
    });

    /// <summary>Deserializes either version of the generic secret parameters.</summary>
    public static GenericServerSecretParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        byte version = reader.Byte();
        var mode = GenericServerPublicParams.ModeFromVersion(version);
        var key = CredentialKeyPair.Read(ref reader, mode);
        reader.Finish();
        return new(version, key);
    }
}

/// <summary>Public server parameters for the generic zkcredential-based protocols.</summary>
public sealed class GenericServerPublicParams
{
    internal GenericServerPublicParams(byte version, CredentialPublicKey key) => (Version, Key) = (version, key);

    internal CredentialPublicKey Key { get; }
    internal CredentialMode Mode => ModeFromVersion(Version);

    /// <summary>The format version, zero for legacy parameters or one for standard parameters.</summary>
    public byte Version { get; }

    /// <summary>Serializes the public parameters in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write(Version);
        Key.Write(writer);
    });

    /// <summary>Deserializes either version of the generic public parameters.</summary>
    public static GenericServerPublicParams Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        byte version = reader.Byte();
        _ = ModeFromVersion(version);
        var key = CredentialPublicKey.Read(ref reader);
        reader.Finish();
        return new(version, key);
    }

    internal static CredentialMode ModeFromVersion(byte version) => version switch
    {
        0 => CredentialMode.Legacy,
        1 => CredentialMode.Standard,
        _ => throw new FormatException("Invalid generic server parameters version."),
    };
}
