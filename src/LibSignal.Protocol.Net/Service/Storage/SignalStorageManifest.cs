// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/storage/SignalStorageManifest.kt,
// StorageId.java, ManifestRecordIdentifierExtensions.kt and StorageRecordProtoUtil.kt, and
// lib/network/src/main/java/org/signal/network/service/StorageServiceService.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using Google.Protobuf;
using LibSignal.Service.Proto.Storage;
using Identifier = LibSignal.Service.Proto.Storage.ManifestRecord.Types.Identifier;

namespace LibSignal.Service.Storage;

/// <summary>The type number and raw key of an item in a storage manifest.</summary>
/// <param name="Type">The numeric ID type, including values from newer protocol versions.</param>
/// <param name="Raw">The bytes used to address the item on the storage service.</param>
public sealed record StorageId(int Type, ByteString Raw)
{
    /// <summary>Creates a storage ID from a known protobuf identifier type.</summary>
    public StorageId(Identifier.Types.Type type, ReadOnlySpan<byte> raw) : this((int)type, ByteString.CopyFrom(raw)) { }

    /// <summary>Whether the item is carried forward as an opaque manifest identifier.</summary>
    public bool IsUnknown => !IsKnownType(Type);

    /// <summary>Determines whether the current storage service reads and writes the type.</summary>
    public static bool IsKnownType(int type) =>
        type != (int)Identifier.Types.Type.Unknown && type != (int)Identifier.Types.Type.Groupv1 &&
        Enum.IsDefined((Identifier.Types.Type)type);

    /// <summary>Creates a replacement ID of the same type.</summary>
    public StorageId WithNewBytes(ReadOnlySpan<byte> raw) => this with { Raw = ByteString.CopyFrom(raw) };

    internal Identifier ToProto() => new() { Type = (Identifier.Types.Type)Type, Raw = Raw };
}

/// <summary>The decrypted storage service manifest with its version, source device and item IDs.</summary>
public sealed class SignalStorageManifest
{
    private readonly ManifestRecord record;

    /// <summary>The initial manifest for an account with no storage records.</summary>
    public static SignalStorageManifest Empty { get; } = new(0, 1, null, []);

    /// <summary>Constructs a manifest to persist locally or encrypt for the service.</summary>
    public SignalStorageManifest(ulong version, uint sourceDeviceId, RecordIkm? recordIkm, IEnumerable<StorageId> storageIds)
        : this(version, CreateRecord(sourceDeviceId, recordIkm, storageIds), null) { }

    private SignalStorageManifest(ulong version, ManifestRecord record, int? protoByteSize)
    {
        Version = version;
        this.record = record;
        RecordIkm = record.RecordIkm.IsEmpty ? null : new RecordIkm(record.RecordIkm);
        StorageIds = Array.AsReadOnly(record.Identifiers.Select(id => new StorageId((int)id.Type, id.Raw)).ToArray());
        StorageIdsByType = new ReadOnlyDictionary<int, IReadOnlyList<StorageId>>(
            StorageIds.GroupBy(id => id.Type).ToDictionary(group => group.Key,
                group => (IReadOnlyList<StorageId>)Array.AsReadOnly(group.ToArray())));
        ProtoByteSize = protoByteSize ?? ToLocalProto().CalculateSize();
    }

    /// <summary>The manifest version.</summary>
    public ulong Version { get; }

    /// <summary>The device that wrote the manifest.</summary>
    public uint SourceDeviceId => record.SourceDevice;

    /// <summary>The input key material, if the manifest uses per-record HKDF keys.</summary>
    public RecordIkm? RecordIkm { get; }

    /// <summary>The item identifiers in their original order.</summary>
    public IReadOnlyList<StorageId> StorageIds { get; }

    /// <summary>The manifest identifiers grouped by numeric type.</summary>
    public IReadOnlyDictionary<int, IReadOnlyList<StorageId>> StorageIdsByType { get; }

    /// <summary>The ID of the first account record, when present.</summary>
    public StorageId? AccountStorageId =>
        StorageIdsByType.GetValueOrDefault((int)Identifier.Types.Type.Account)?.FirstOrDefault();

    /// <summary>The manifest version followed by the writing device ID.</summary>
    public string VersionString => FormattableString.Invariant($"{Version}.{SourceDeviceId}");

    /// <summary>The size of the original encoded manifest, or its local encoding for a new manifest.</summary>
    public int ProtoByteSize { get; }

    /// <summary>Serializes the decrypted manifest for local persistence.</summary>
    public byte[] Serialize() => ToLocalProto().ToByteArray();

    /// <summary>Reads a manifest previously serialized for local persistence.</summary>
    public static SignalStorageManifest Deserialize(ReadOnlySpan<byte> serialized)
    {
        var outer = StorageManifest.Parser.ParseFrom(serialized);
        return new(outer.Version, ManifestRecord.Parser.ParseFrom(outer.Value), serialized.Length);
    }

    /// <summary>Encrypts the manifest for upload using its version-specific key.</summary>
    public StorageManifest Encrypt(StorageKey key)
    {
        var remote = record.Clone();
        remote.Version = Version;
        return new()
        {
            Version = Version,
            Value = ByteString.CopyFrom(SignalStorageCipher.Encrypt(key.DeriveManifestKey(Version), remote.ToByteArray()))
        };
    }

    /// <summary>Authenticates the downloaded manifest and decodes its contents.</summary>
    public static SignalStorageManifest Decrypt(StorageManifest outer, StorageKey key)
    {
        var inner = ManifestRecord.Parser.ParseFrom(SignalStorageCipher.Decrypt(key.DeriveManifestKey(outer.Version), outer.Value.Span));
        if (inner.Version != outer.Version)
            throw new InvalidDataException("The encrypted manifest version does not match the service version.");
        return new(inner.Version, inner, outer.CalculateSize());
    }

    private StorageManifest ToLocalProto()
    {
        var local = record.Clone();
        local.Version = 0;
        return new() { Version = Version, Value = local.ToByteString() };
    }

    private static ManifestRecord CreateRecord(uint deviceId, RecordIkm? ikm, IEnumerable<StorageId> ids)
    {
        var value = new ManifestRecord { SourceDevice = deviceId, RecordIkm = ikm?.Value ?? ByteString.Empty };
        value.Identifiers.Add(ids.Select(id => id.ToProto()));
        return value;
    }
}
