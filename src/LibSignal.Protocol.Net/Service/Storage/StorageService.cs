// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/service/StorageServiceService.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Service.Proto.Storage;

namespace LibSignal.Service.Storage;

/// <summary>Reads and writes authenticated storage manifests and encrypted record batches.</summary>
public sealed class StorageService(StorageServiceApi api, StorageKey key)
{
    private const int ReadBatchSize = 1000;

    /// <summary>Downloads the latest manifest version without decrypting its contents.</summary>
    public async Task<ulong?> GetManifestVersionAsync(CancellationToken cancellationToken = default)
    {
        string authorization = await api.GetAuthAsync(cancellationToken).ConfigureAwait(false);
        return (await api.GetManifestAsync(authorization, cancellationToken).ConfigureAwait(false))?.Version;
    }

    /// <summary>Downloads and decrypts the latest manifest, or returns null when none exists.</summary>
    public async Task<SignalStorageManifest?> GetManifestAsync(CancellationToken cancellationToken = default)
    {
        string authorization = await api.GetAuthAsync(cancellationToken).ConfigureAwait(false);
        var wire = await api.GetManifestAsync(authorization, cancellationToken).ConfigureAwait(false);
        return wire is null ? null : SignalStorageManifest.Decrypt(wire, key);
    }

    /// <summary>Downloads and decrypts the manifest if the service has a different version.</summary>
    public async Task<SignalStorageManifest?> GetManifestIfDifferentAsync(ulong version,
        CancellationToken cancellationToken = default)
    {
        string authorization = await api.GetAuthAsync(cancellationToken).ConfigureAwait(false);
        var wire = await api.GetManifestIfDifferentAsync(authorization, version, cancellationToken).ConfigureAwait(false);
        return wire is null ? null : SignalStorageManifest.Decrypt(wire, key);
    }

    /// <summary>Downloads records in service-sized batches and returns placeholders for opaque IDs.</summary>
    public async Task<IReadOnlyList<SignalStorageRecord>> ReadRecordsAsync(IEnumerable<StorageId> ids,
        RecordIkm? recordIkm = null, CancellationToken cancellationToken = default)
    {
        var requested = ids.ToArray();
        var output = new List<SignalStorageRecord>(requested.Length);
        var known = requested.Where(id => !id.IsUnknown).ToArray();
        if (known.Length != 0)
        {
            string authorization = await api.GetAuthAsync(cancellationToken).ConfigureAwait(false);
            foreach (var batch in known.Chunk(ReadBatchSize))
            {
                var types = batch.ToDictionary(id => id.Raw, id => id.Type);
                var read = new ReadOperation();
                read.ReadKey.Add(batch.Select(id => id.Raw));
                var response = await api.ReadItemsAsync(authorization, read, cancellationToken).ConfigureAwait(false);
                foreach (var item in response.Items)
                {
                    if (!types.TryGetValue(item.Key, out int type))
                        throw new InvalidDataException("The storage service returned an item that was not requested.");
                    output.Add(SignalStorageRecord.Decrypt(item, type, key, recordIkm));
                }
            }
        }

        output.AddRange(requested.Where(id => id.IsUnknown).Select(SignalStorageRecord.ForUnknown));
        return output;
    }

    /// <summary>Uploads the next manifest and its associated insertions and deletions in one operation.</summary>
    public async Task WriteRecordsAsync(SignalStorageManifest manifest, IEnumerable<SignalStorageRecord> inserts,
        IEnumerable<ByteString>? deletes = null, bool clearAll = false, CancellationToken cancellationToken = default)
    {
        var write = new WriteOperation { Manifest = manifest.Encrypt(key), ClearAll = clearAll };
        write.InsertItem.Add(inserts.Select(record => record.Encrypt(key, manifest.RecordIkm)));
        if (!clearAll && deletes is not null)
            write.DeleteKey.Add(deletes);
        string authorization = await api.GetAuthAsync(cancellationToken).ConfigureAwait(false);
        await api.WriteItemsAsync(authorization, write, cancellationToken).ConfigureAwait(false);
    }
}
