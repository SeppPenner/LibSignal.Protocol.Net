// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using Google.Protobuf;
using LibSignal.KeyTrans.Proto;

namespace LibSignal.KeyTrans;

/// <summary>A key transparency proof or stored state did not pass validation.</summary>
public sealed class KeyTransparencyException : IOException
{
    internal KeyTransparencyException(string message) : base(message) { }
}

/// <summary>A verified key transparency tree head and its root.</summary>
public sealed class VerifiedTreeHead
{
    private readonly TreeHead head;

    internal VerifiedTreeHead(TreeHead head, ByteString root)
    {
        LeftBalancedTree.ValidateSize(head.TreeSize);
        MerkleProof.Hash(root);
        this.head = head.Clone();
        Root = root;
    }

    /// <summary>The authenticated number of leaves in the log.</summary>
    public ulong Size => head.TreeSize;

    /// <summary>The authenticated tree timestamp in Unix epoch milliseconds.</summary>
    public long Timestamp => head.Timestamp;

    /// <summary>The authenticated Merkle root.</summary>
    public ByteString Root { get; }

    /// <summary>Restores a previously verified tree head from trusted local storage.</summary>
    public static VerifiedTreeHead FromStored(StoredTreeHead stored)
    {
        ArgumentNullException.ThrowIfNull(stored);
        return new VerifiedTreeHead(stored.TreeHead ?? throw new KeyTransparencyException("Missing stored tree head."), stored.Root);
    }

    /// <summary>Serializes the verified tree head for storage.</summary>
    public StoredTreeHead ToStored(DateTimeOffset storedAt) => new()
    {
        TreeHead = head.Clone(),
        Root = Root,
        StoredAtMs = checked((ulong)storedAt.ToUnixTimeMilliseconds()),
    };
}

/// <summary>Authenticated monitoring state for one search key.</summary>
public sealed class KeyMonitoringState
{
    internal KeyMonitoringState(ByteString index, ulong position, IDictionary<ulong, uint> pointers,
        bool owned, ByteString searchKey, uint maxObservedVersion)
    {
        MerkleProof.Hash(index);
        if (position >= LeftBalancedTree.MaxSize || pointers.Count == 0 ||
            pointers.Keys.Any(pointer => pointer < position || pointer >= LeftBalancedTree.MaxSize))
            throw new KeyTransparencyException("Invalid stored monitoring position or pointer.");
        Index = index;
        Position = position;
        Pointers = new ReadOnlyDictionary<ulong, uint>(new Dictionary<ulong, uint>(pointers));
        Owned = owned;
        SearchKey = searchKey;
        MaxObservedVersion = maxObservedVersion;
    }

    /// <summary>The VRF output for the search key.</summary>
    public ByteString Index { get; }

    /// <summary>The first occurrence of the search key in the log.</summary>
    public ulong Position { get; }

    /// <summary>The mapped log positions and verified version counters.</summary>
    public IReadOnlyDictionary<ulong, uint> Pointers { get; }

    /// <summary>Whether the monitored key belongs to the caller.</summary>
    public bool Owned { get; }

    /// <summary>The encoded identifier supplied to the key transparency service.</summary>
    public ByteString SearchKey { get; }

    /// <summary>The largest version observed in verified monitoring or search steps.</summary>
    public uint MaxObservedVersion { get; }

    /// <summary>The greatest known version for the search key.</summary>
    public uint GreatestVersion => Math.Max(MaxObservedVersion, Pointers.Values.Max());

    /// <summary>The largest log position with a tracked version.</summary>
    public ulong LatestLogPosition => Pointers.Keys.Max();

    /// <summary>The smallest tree size that adds an ancestor to a monitored position.</summary>
    public ulong? NextMonitor => ImplicitTree.NextMonitor(Pointers.Keys);

    /// <summary>Restores a previously verified monitoring state from trusted local storage.</summary>
    public static KeyMonitoringState FromStored(StoredMonitoringData stored)
    {
        ArgumentNullException.ThrowIfNull(stored);
        return new KeyMonitoringState(stored.Index, stored.Pos, stored.Ptrs, stored.Owned, stored.SearchKey, stored.MaxObservedVersion);
    }

    /// <summary>Serializes the monitoring state for storage.</summary>
    public StoredMonitoringData ToStored()
    {
        var stored = new StoredMonitoringData
        {
            Index = Index,
            Pos = Position,
            Owned = Owned,
            SearchKey = SearchKey,
            MaxObservedVersion = MaxObservedVersion,
        };
        foreach ((ulong position, uint counter) in Pointers)
            stored.Ptrs.Add(position, counter);
        return stored;
    }
}

/// <summary>The result of a verified search.</summary>
/// <param name="Value">The authenticated value for the search key.</param>
/// <param name="TreeHead">The authenticated tree head.</param>
/// <param name="Monitoring">The updated monitoring state, when tracked.</param>
/// <param name="LogPosition">The log position of the returned version.</param>
public sealed record KeySearchResult(ByteString Value, VerifiedTreeHead TreeHead, KeyMonitoringState? Monitoring, ulong LogPosition);

/// <summary>Updates from a verified monitoring operation.</summary>
/// <param name="TreeHead">The authenticated tree head.</param>
/// <param name="Monitoring">The updated monitoring state for each requested key.</param>
public sealed record KeyMonitorResult(VerifiedTreeHead TreeHead, IReadOnlyDictionary<ByteString, KeyMonitoringState> Monitoring);
