// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/{left_balanced,implicit,guide}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;

namespace LibSignal.KeyTrans;

internal static class LeftBalancedTree
{
    internal const ulong MaxSize = 1UL << 62;

    internal static ulong Root(ulong width) => (1UL << BitOperations.Log2(width)) - 1;
    internal static int Level(ulong node) => BitOperations.TrailingZeroCount(~node);
    internal static bool IsLeaf(ulong node) => (node & 1) == 0;

    internal static ulong Left(ulong node) => node ^ (1UL << (Level(node) - 1));

    internal static ulong Right(ulong node) => node ^ (3UL << (Level(node) - 1));

    internal static ulong? Parent(ulong node)
    {
        int level = Level(node);
        return level >= 63 ? null : (node | (1UL << level)) & ~(1UL << (level + 1));
    }

    internal static ulong? Parent(ulong node, ulong size)
    {
        if (node >= size || node == Root(size))
            return null;
        ulong? parent = Parent(node);
        while (parent >= size)
            parent = Parent(parent.Value);
        return parent;
    }

    internal static void ValidateSize(ulong size)
    {
        if (size == 0 || size > MaxSize)
            throw new KeyTransparencyException("Tree size is outside the supported range.");
    }
}

internal readonly struct ImplicitTree
{
    internal ImplicitTree(ulong start, ulong size)
    {
        LeftBalancedTree.ValidateSize(size);
        if (start >= size)
            throw new KeyTransparencyException("The initial position is outside the tree.");
        Start = start;
        Size = size;
    }

    internal ulong Start { get; }
    internal ulong Size { get; }

    internal ulong Root => MoveWithin(LeftBalancedTree.Root(Size));

    private ulong MoveWithin(ulong node)
    {
        while (node < Start || node >= Size)
        {
            if (LeftBalancedTree.IsLeaf(node))
                throw new KeyTransparencyException("Search left the expected tree range.");
            node = node < Start ? LeftBalancedTree.Right(node) : LeftBalancedTree.Left(node);
        }
        return node;
    }

    internal IEnumerable<ulong> MonitoringPath(ulong node)
    {
        if (node < Start || node >= Size)
            throw new KeyTransparencyException("Monitored entry is outside the search range.");
        ulong root = Root;
        for (ulong current = node; current != root;)
        {
            current = LeftBalancedTree.Parent(current, Size) ?? throw new KeyTransparencyException("Invalid monitoring path.");
            if (current > node)
                yield return current;
        }
    }

    internal IReadOnlyList<ulong> FullMonitoringPath(ulong node)
    {
        List<ulong> path = MonitoringPath(node).ToList();
        var known = new HashSet<ulong>(path) { node };
        List<ulong> frontier = Frontier();
        int last = frontier.FindLastIndex(known.Contains);
        if (last < 0)
            throw new KeyTransparencyException("Invalid monitoring frontier.");
        path.AddRange(frontier.Skip(last + 1));
        return path;
    }

    internal (int Step, ulong Position) Guide(uint? desiredVersion, Func<ulong, uint> readCounter)
    {
        List<ulong> positions = desiredVersion.HasValue ? [Root] : Frontier();
        var versions = new SortedDictionary<ulong, uint>();
        foreach (ulong position in positions)
            versions.Add(position, readCounter(position));

        uint target = desiredVersion ?? versions.Last().Value;
        ulong last = desiredVersion.HasValue
            ? positions[0]
            : versions.First(entry => entry.Value == target).Key;
        while (!LeftBalancedTree.IsLeaf(last))
        {
            bool goRight = versions[last] < target;
            if (last == (goRight ? Size - 1 : Start))
                break;
            last = MoveWithin(goRight ? LeftBalancedTree.Right(last) : LeftBalancedTree.Left(last));
            positions.Add(last);
            versions.Add(last, readCounter(last));
        }

        uint previous = 0;
        ulong? match = null;
        foreach ((ulong position, uint counter) in versions)
        {
            if (counter < previous)
                throw new KeyTransparencyException("Search proof counters are out of order.");
            if (match is null && counter == target)
                match = position;
            previous = counter;
        }
        if (match is not { } result)
            throw new KeyTransparencyException("The requested key version was absent from the search proof.");
        return (positions.IndexOf(result), result);
    }

    internal List<ulong> Frontier()
    {
        ulong position = Root;
        var frontier = new List<ulong> { position };
        while (position != Size - 1)
        {
            position = MoveWithin(LeftBalancedTree.Right(position));
            frontier.Add(position);
        }
        return frontier;
    }

    internal static ulong? NextMonitor(IEnumerable<ulong> entries)
    {
        ulong? earliest = null;
        foreach (ulong entry in entries)
        {
            ulong position = entry;
            while (position <= entry)
            {
                if (LeftBalancedTree.Parent(position) is not { } parent)
                    return null;
                position = parent;
            }
            ulong next = position + 1;
            earliest = earliest.HasValue ? Math.Min(earliest.Value, next) : next;
        }
        return earliest;
    }
}
