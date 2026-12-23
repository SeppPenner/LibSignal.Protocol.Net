// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/{log,prefix,commitments}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.KeyTrans.Proto;

namespace LibSignal.KeyTrans;

internal static class MerkleProof
{
    internal static ReadOnlySpan<byte> Hash(ByteString bytes) => bytes.Length == 32
        ? bytes.Span
        : throw new KeyTransparencyException("A hash must contain 32 bytes.");

    internal static byte[] Leaf(ReadOnlySpan<byte> index, ulong position, ProofStep step)
    {
        PrefixProof prefix = step.Prefix ?? throw new KeyTransparencyException("The proof step has no prefix proof.");
        if (prefix.Proof.Count != 256)
            throw new KeyTransparencyException("The prefix proof is incomplete.");

        Span<byte> initial = stackalloc byte[45];
        initial[0] = 0;
        index.CopyTo(initial[1..]);
        BinaryPrimitives.WriteUInt32BigEndian(initial[33..], prefix.Counter);
        BinaryPrimitives.WriteUInt64BigEndian(initial[37..], position);

        Span<byte> current = stackalloc byte[32];
        SHA256.HashData(initial, current);
        Span<byte> input = stackalloc byte[65];
        input[0] = 1;
        for (int i = 0; i < prefix.Proof.Count; i++)
        {
            ReadOnlySpan<byte> other = Hash(prefix.Proof[i]);
            int bit = 255 - i;
            bool right = (index[bit / 8] & (1 << (7 - bit % 8))) != 0;
            (right ? other : current).CopyTo(input[1..]);
            (right ? current : other).CopyTo(input[33..]);
            SHA256.HashData(input, current);
        }

        Span<byte> leaf = stackalloc byte[64];
        current.CopyTo(leaf);
        Hash(step.Commitment).CopyTo(leaf[32..]);
        return SHA256.HashData(leaf);
    }

    private static readonly byte[] CommitmentKey = Convert.FromHexString("d821f8790d97709796b4d7903357c3f5");

    internal static byte[] Commit(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value, ReadOnlySpan<byte> opening)
    {
        if (key.Length > ushort.MaxValue || opening.Length != 16)
            throw new KeyTransparencyException("Invalid commitment key or opening length.");

        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, CommitmentKey);
        mac.AppendData(opening);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)key.Length);
        mac.AppendData(length[..2]);
        mac.AppendData(key);
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)value.Length);
        mac.AppendData(length);
        mac.AppendData(value);
        return mac.GetHashAndReset();
    }

    internal static void VerifyOpening(ReadOnlySpan<byte> key, ByteString value, ByteString opening, ByteString commitment)
    {
        byte[] framed = new byte[checked(value.Length + 4)];
        BinaryPrimitives.WriteUInt32BigEndian(framed, (uint)value.Length);
        value.Span.CopyTo(framed.AsSpan(4));
        if (!Commit(key, framed, opening.Span).AsSpan().SequenceEqual(Hash(commitment)))
            throw new KeyTransparencyException("The commitment opening did not verify.");
    }

    private readonly record struct Node(bool Interior, byte[] Hash);

    private static Node Combine(Node left, Node right)
    {
        Span<byte> input = stackalloc byte[66];
        input[0] = left.Interior ? (byte)1 : (byte)0;
        left.Hash.CopyTo(input[1..]);
        input[33] = right.Interior ? (byte)1 : (byte)0;
        right.Hash.CopyTo(input[34..]);
        return new Node(true, SHA256.HashData(input));
    }

    internal static byte[] Inclusion(ulong size, SortedDictionary<ulong, byte[]> leaves, IList<ByteString> proof)
    {
        LeftBalancedTree.ValidateSize(size);
        if (leaves.Count == 0)
            throw new KeyTransparencyException("An inclusion proof must cover at least one leaf.");
        using var positions = ((IEnumerable<KeyValuePair<ulong, byte[]>>)leaves).GetEnumerator();
        bool hasLeaf = positions.MoveNext();
        int used = 0;
        Node root = Subtree(0, size);
        if (hasLeaf || used != proof.Count)
            throw new KeyTransparencyException("The batch inclusion proof has unexpected entries.");
        return root.Hash;

        Node Subtree(ulong start, ulong count)
        {
            if (!hasLeaf || positions.Current.Key >= start + count)
            {
                if (used == proof.Count)
                    throw new KeyTransparencyException("The batch inclusion proof is incomplete.");
                return new Node(count > 1, Hash(proof[used++]).ToArray());
            }
            if (count == 1)
            {
                byte[] hash = positions.Current.Value;
                hasLeaf = positions.MoveNext();
                return new Node(false, hash);
            }
            ulong split = 1UL << BitOperations.Log2(count - 1);
            return Combine(Subtree(start, split), Subtree(start + split, count - split));
        }
    }

    internal static void VerifyConsistency(ulong oldSize, ulong size, IList<ByteString> proof,
        ReadOnlySpan<byte> oldRoot, ReadOnlySpan<byte> root)
    {
        LeftBalancedTree.ValidateSize(size);
        if (oldSize == 0 || oldSize >= size)
            throw new KeyTransparencyException("Invalid tree sizes in the consistency proof.");
        var ids = new List<ulong>();
        ConsistencyNodes(oldSize, size, true, 0, ids);
        if (ids.Count != proof.Count)
            throw new KeyTransparencyException("The consistency proof has an unexpected length.");

        var calculator = new RootCalculator();
        int offset = 0;
        if (BitOperations.IsPow2(oldSize))
        {
            calculator.Insert(BitOperations.Log2(oldSize), oldRoot.ToArray());
        }
        else
        {
            ulong remaining = oldSize;
            ulong start = 0;
            while (remaining > 0)
            {
                ulong subtree = 1UL << BitOperations.Log2(remaining);
                if (offset >= ids.Count || ids[offset] != 2 * start + subtree - 1)
                    throw new KeyTransparencyException("The consistency proof does not match the previous tree shape.");
                calculator.Insert(BitOperations.Log2(subtree), Hash(proof[offset++]).ToArray());
                start += subtree;
                remaining -= subtree;
            }
            if (!oldRoot.SequenceEqual(calculator.Root()))
                throw new KeyTransparencyException("The consistency proof does not match the previous tree root.");
        }

        for (; offset < ids.Count; offset++)
            calculator.Insert(LeftBalancedTree.Level(ids[offset]), Hash(proof[offset]).ToArray());
        if (!root.SequenceEqual(calculator.Root()))
            throw new KeyTransparencyException("The consistency proof does not match the current tree root.");
    }

    private static void ConsistencyNodes(ulong from, ulong to, bool excludeFirst, ulong offset, List<ulong> nodes)
    {
        if (from == to)
        {
            if (!excludeFirst)
                nodes.Add(offset + LeftBalancedTree.Root(2 * to - 1));
            return;
        }

        ulong split = 1UL << BitOperations.Log2(to - 1);
        if (from <= split)
        {
            ConsistencyNodes(from, split, excludeFirst, offset, nodes);
            nodes.Add(offset + 2 * split + LeftBalancedTree.Root(2 * (to - split) - 1));
        }
        else
        {
            nodes.Add(offset + split - 1);
            ConsistencyNodes(from - split, to - split, false, offset + 2 * split, nodes);
        }
    }

    private sealed class RootCalculator
    {
        private readonly Node?[] chain = new Node?[64];

        internal void Insert(int level, byte[] hash)
        {
            var current = new Node(level != 0, hash);
            while (chain[level] is { } left)
            {
                current = Combine(left, current);
                chain[level++] = null;
            }
            chain[level] = current;
        }

        internal byte[] Root()
        {
            Node? root = null;
            foreach (Node? candidate in chain)
                if (candidate is { } node)
                    root = root is { } right ? Combine(node, right) : node;
            return root?.Hash ?? throw new KeyTransparencyException("The consistency proof has no root.");
        }
    }
}
