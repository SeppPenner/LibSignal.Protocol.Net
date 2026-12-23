// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/api/groups/group_send_endorsement.rs, rust/zkgroup/src/api/server_params.rs and rust/zkgroup/src/api/endorsement_expiration.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

public sealed partial class ServerSecretParams
{
    /// <summary>Returns the dedicated root key pair for group send endorsements.</summary>
    public EndorsementServerRootKeyPair GetEndorsementRootKeyPair() => new(EndorsementKey);
}

public sealed partial class ServerPublicParams
{
    /// <summary>Returns the public root key for group send endorsements.</summary>
    public EndorsementPublicKey GetEndorsementPublicKey() => new(EndorsementKey);
}

/// <summary>The group send endorsement root held by the issuing server.</summary>
public sealed class EndorsementServerRootKeyPair
{
    internal EndorsementServerRootKeyPair(EndorsementRootKey key) => Key = key;

    internal EndorsementRootKey Key { get; }

    /// <summary>Returns the corresponding public root key.</summary>
    public EndorsementPublicKey GetPublicKey() => new(Key.PublicKey);

    /// <summary>Serializes the secret root key with its reserved version byte.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.Write(Key.Secret);
    });

    /// <summary>Deserializes an endorsement root key pair.</summary>
    public static EndorsementServerRootKeyPair Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var key = new EndorsementServerRootKeyPair(new(reader.Scalar()));
        reader.Finish();
        return key;
    }
}

/// <summary>The public root key used to verify group send endorsement responses.</summary>
public sealed class EndorsementPublicKey
{
    internal EndorsementPublicKey(RistrettoPoint point) => Point = point;

    internal RistrettoPoint Point { get; }

    /// <summary>Serializes the root public key with its reserved version byte.</summary>
    public byte[] Serialize() => [0, .. Point.Encode()];

    /// <summary>Deserializes an endorsement root public key.</summary>
    public static EndorsementPublicKey Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var key = new EndorsementPublicKey(reader.Point());
        reader.Finish();
        return key;
    }
}

/// <summary>A group send endorsement key pair bound to one expiration time.</summary>
public sealed class GroupSendDerivedKeyPair
{
    private GroupSendDerivedKeyPair(EndorsementDerivedKey key, ulong expiration) => (Key, Expiration) = (key, expiration);

    internal EndorsementDerivedKey Key { get; }

    /// <summary>The expiration time in Unix epoch seconds.</summary>
    public ulong Expiration { get; }

    /// <summary>Derives the endorsement key pair for an expiration from the server parameters.</summary>
    public static GroupSendDerivedKeyPair ForExpiration(ulong expiration, ServerSecretParams server) =>
        ForExpiration(expiration, server.GetEndorsementRootKeyPair());

    /// <summary>Derives the endorsement key pair for an expiration from the endorsement root.</summary>
    public static GroupSendDerivedKeyPair ForExpiration(ulong expiration, EndorsementServerRootKeyPair root)
    {
        using var tag = Tag(expiration);
        return new(root.Key.Derive(tag), expiration);
    }

    internal static ShoHmacSha256 Tag(ulong expiration)
    {
        var sho = new ShoHmacSha256("20240215_Signal_GroupSendEndorsement"u8);
        sho.AbsorbUInt64(expiration);
        return sho;
    }

    /// <summary>Serializes the derived key pair in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        Key.Write(writer);
        writer.Write(Expiration);
    });

    /// <summary>Deserializes a derived endorsement key pair.</summary>
    public static GroupSendDerivedKeyPair Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new GroupSendDerivedKeyPair(EndorsementDerivedKey.Read(ref reader), reader.UInt64());
        reader.Finish();
        return result;
    }
}

/// <summary>A server-issued batch of group send endorsements.</summary>
public sealed class GroupSendEndorsementsResponse
{
    private readonly EndorsementResponse response;

    private GroupSendEndorsementsResponse(EndorsementResponse response, ulong expiration) =>
        (this.response, Expiration) = (response, expiration);

    /// <summary>The shared expiration time in Unix epoch seconds.</summary>
    public ulong Expiration { get; }

    /// <summary>Returns the default day-aligned expiration given the current Unix time.</summary>
    public static ulong DefaultExpiration(ulong currentTime)
    {
        ulong day = CredentialTime.SecondsPerDay;
        ulong expiration = checked(currentTime - currentTime % day + 2 * day);
        return expiration - currentTime < day + 3600 ? checked(expiration + day) : expiration;
    }

    /// <summary>Issues endorsements for all members' ciphertexts with 32 bytes of fresh randomness.</summary>
    public static GroupSendEndorsementsResponse Issue(IEnumerable<UuidCiphertext> members, GroupSendDerivedKeyPair key,
        ReadOnlySpan<byte> randomness)
    {
        var sorted = Sort(members.Select(member => member.Points.First));
        return new(EndorsementResponse.Issue(sorted.Select(item => item.Point).ToArray(), key.Key, randomness), key.Expiration);
    }

    /// <summary>Verifies endorsements for service IDs and returns them in the input order.</summary>
    public GroupSendEndorsement[] ReceiveWithServiceIds(IEnumerable<ServiceId> members, GroupSecretParams group,
        EndorsementPublicKey root, ulong currentTime) => Receive(members.Select(member => group.UidKey.First * Uid.FirstPoint(member)), root, currentTime);

    /// <summary>Verifies endorsements for ciphertexts and returns them in the input order.</summary>
    public GroupSendEndorsement[] ReceiveWithCiphertexts(IEnumerable<UuidCiphertext> members, EndorsementPublicKey root,
        ulong currentTime) => Receive(members.Select(member => member.Points.First), root, currentTime);

    /// <summary>Serializes the response in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        response.Write(writer);
        writer.Write(Expiration);
    });

    /// <summary>Deserializes a group send endorsement response.</summary>
    public static GroupSendEndorsementsResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new GroupSendEndorsementsResponse(EndorsementResponse.Read(ref reader), reader.UInt64());
        reader.Finish();
        return result;
    }

    private GroupSendEndorsement[] Receive(IEnumerable<RistrettoPoint> members, EndorsementPublicKey root, ulong currentTime)
    {
        ulong remaining = Expiration > currentTime ? Expiration - currentTime : 0;
        if (!CredentialTime.IsDayAligned(Expiration) || remaining < 7200 || remaining > 7 * CredentialTime.SecondsPerDay)
            throw new CryptographicException("Invalid group send endorsement expiration.");

        using var tag = GroupSendDerivedKeyPair.Tag(Expiration);
        var key = EndorsementRootKey.DerivePublicKey(root.Point, tag);
        var sorted = Sort(members);
        var ordered = response.Receive(sorted.Select(item => item.Point).ToArray(), key);
        var result = new GroupSendEndorsement[ordered.Length];
        for (int i = 0; i < ordered.Length; i++)
            result[sorted[i].Index] = new(ordered[i]);
        return result;
    }

    private static (int Index, RistrettoPoint Point, byte[] SortKey)[] Sort(IEnumerable<RistrettoPoint> points)
    {
        var indexed = points.Select((point, index) => (Index: index, Point: point, SortKey: (point + point).Encode())).ToArray();
        Array.Sort(indexed, static (a, b) => a.SortKey.AsSpan().SequenceCompareTo(b.SortKey));
        return indexed;
    }
}

/// <summary>An endorsement for a group member or a combined set of members.</summary>
public sealed class GroupSendEndorsement
{
    private readonly Endorsement endorsement;

    internal GroupSendEndorsement(Endorsement endorsement) => this.endorsement = endorsement;

    /// <summary>Combines endorsements from the same issuance into one endorsement.</summary>
    public static GroupSendEndorsement Combine(IEnumerable<GroupSendEndorsement> endorsements) =>
        new(Endorsement.Combine(endorsements.Select(item => item.endorsement)));

    /// <summary>Removes an endorsement from a previously combined endorsement.</summary>
    public GroupSendEndorsement Remove(GroupSendEndorsement other) => new(endorsement.Remove(other.endorsement));

    /// <summary>Generates a cacheable token from an endorsement issued for a group.</summary>
    public GroupSendToken ToToken(GroupSecretParams group) => new(endorsement.ToToken(group.UidKey.First.Invert()));

    /// <summary>Generates a cacheable token from an endorsement issued for a call link.</summary>
    public GroupSendToken ToToken(CallLinkSecretParams link) => new(endorsement.ToToken(link.Key.First.Invert()));

    /// <summary>Serializes the endorsement in libsignal bincode format.</summary>
    public byte[] Serialize() => [0, .. endorsement.Serialize()];

    /// <summary>Deserializes a group send endorsement.</summary>
    public static GroupSendEndorsement Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var endorsement = reader.Point();
        reader.Finish();
        return new(new Endorsement(endorsement));
    }
}

/// <summary>A cacheable token derived from a group send endorsement.</summary>
public sealed class GroupSendToken
{
    private readonly byte[] token;

    internal GroupSendToken(byte[] token) => this.token = token;

    /// <summary>Attaches the issuing batch's expiration time.</summary>
    public GroupSendFullToken ToFullToken(ulong expiration) => new(token, expiration);

    /// <summary>Serializes the token in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.WriteVector(token);
    });

    /// <summary>Deserializes a cached group send token.</summary>
    public static GroupSendToken Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new GroupSendToken(reader.ByteVector());
        reader.Finish();
        return result;
    }
}

/// <summary>A group send token with its expiration time for verification by the server.</summary>
public sealed class GroupSendFullToken
{
    private readonly byte[] token;

    internal GroupSendFullToken(byte[] token, ulong expiration) => (this.token, Expiration) = (token, expiration);

    /// <summary>The token expiration time in Unix epoch seconds.</summary>
    public ulong Expiration { get; }

    /// <summary>Verifies the token for the exact set of recipients and checks its expiration.</summary>
    public bool Verify(IEnumerable<ServiceId> recipients, GroupSendDerivedKeyPair key, ulong currentTime)
    {
        if (currentTime > Expiration || key.Expiration != Expiration)
            return false;

        var sum = RistrettoPoint.Identity;
        foreach (var recipient in recipients)
            sum += Uid.FirstPoint(recipient);
        return key.Key.Verify(sum, token);
    }

    /// <summary>Serializes the token and expiration in libsignal bincode format.</summary>
    public byte[] Serialize() => Bincode.Serialize(writer =>
    {
        writer.Write((byte)0);
        writer.WriteVector(token);
        writer.Write(Expiration);
    });

    /// <summary>Deserializes a full group send token.</summary>
    public static GroupSendFullToken Deserialize(ReadOnlySpan<byte> bytes)
    {
        var reader = new BincodeReader(bytes);
        reader.Version(0);
        var result = new GroupSendFullToken(reader.ByteVector(), reader.UInt64());
        reader.Finish();
        return result;
    }
}
