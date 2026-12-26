// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/keytrans/src/verify.rs and rust/keytrans/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using Google.Protobuf;
using LibSignal.KeyTrans.Proto;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace LibSignal.KeyTrans;

/// <summary>Verifies key transparency searches and monitoring responses against server and auditor keys.</summary>
public sealed class KeyTransparency
{
    internal static readonly ByteString DistinguishedKey = ByteString.CopyFromUtf8("distinguished");
    private readonly byte[] signingKey;
    private readonly VrfPublicKey vrfKey;
    private readonly byte[][] auditors;

    /// <summary>Creates a verifier with an Ed25519 signing key, VRF key and at least one Ed25519 auditor key.</summary>
    public KeyTransparency(ReadOnlySpan<byte> signingKey, ReadOnlySpan<byte> vrfKey, IEnumerable<ReadOnlyMemory<byte>> auditorKeys)
    {
        ArgumentNullException.ThrowIfNull(auditorKeys);
        this.signingKey = DecodeSigningKey(signingKey);
        this.vrfKey = new VrfPublicKey(vrfKey);
        auditors = auditorKeys.Select(key => DecodeSigningKey(key.Span)).ToArray();
        if (auditors.Length == 0)
            throw new ArgumentException("At least one auditor key is required.", nameof(auditorKeys));
    }

    private static byte[] DecodeSigningKey(ReadOnlySpan<byte> key)
    {
        byte[] bytes = key.ToArray();
        if (bytes.Length != 32 || !Ed25519.ValidatePublicKeyFull(bytes, 0))
            throw new ArgumentException("Invalid Ed25519 public key.", nameof(key));
        return bytes;
    }

    /// <summary>Verifies a search proof, its value, the signed tree head and its consistency with remembered heads.</summary>
    public KeySearchResult VerifySearch(ByteString searchKey, CondensedTreeSearchResponse response, FullTreeHead fullHead,
        DateTimeOffset now, VerifiedTreeHead? last = null, VerifiedTreeHead? distinguished = null,
        KeyMonitoringState? monitoring = null, bool forceMonitor = false, uint? version = null)
    {
        ArgumentNullException.ThrowIfNull(searchKey);
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(fullHead);
        var head = fullHead.TreeHead ?? throw new KeyTransparencyException("Missing tree head.");
        var proof = response.Search ?? throw new KeyTransparencyException("Missing search proof.");
        ByteString value = response.Value?.Value ?? throw new KeyTransparencyException("Missing search value.");
        var tree = new ImplicitTree(proof.Pos, head.TreeSize);
        byte[] index = vrfKey.VerifyProof(searchKey.Span, response.VrfProof.Span);
        int next = 0;
        var leaves = new SortedDictionary<ulong, byte[]>();
        var counters = new Dictionary<ulong, uint>();

        var (stepIndex, position) = tree.Guide(version, entry =>
        {
            if (next == proof.Steps.Count)
                throw new KeyTransparencyException("The search proof has too few steps.");
            ProofStep step = proof.Steps[next++];
            leaves.Add(entry, MerkleProof.Leaf(index, proof.Pos, step));
            uint counter = step.Prefix.Counter;
            counters.Add(entry, counter);
            return counter;
        });

        if (next != proof.Steps.Count)
            throw new KeyTransparencyException("The search proof has extra steps.");
        byte[] root = MerkleProof.Inclusion(head.TreeSize, leaves, proof.Inclusion);
        ProofStep result = proof.Steps[stepIndex];
        MerkleProof.VerifyOpening(searchKey.Span, value, response.Opening, result.Commitment);
        VerifiedTreeHead verifiedHead = VerifyFullHead(fullHead, root, last, distinguished, now);

        ulong size = searchKey.Equals(DistinguishedKey) ? position + 1 : head.TreeSize;
        uint counter = result.Prefix.Counter;
        ByteString commitmentIndex = ByteString.CopyFrom(index);
        if (monitoring is null && forceMonitor)
            monitoring = new KeyMonitoringState(commitmentIndex, proof.Pos, new Dictionary<ulong, uint> { [position] = counter },
                true, searchKey, counter);
        if (monitoring is not null)
        {
            if (!monitoring.Index.Equals(commitmentIndex) || monitoring.Position != proof.Pos)
                throw new KeyTransparencyException("The search proof diverges from stored monitoring state.");
            var range = new ImplicitTree(proof.Pos, size);
            var pointers = new Dictionary<ulong, uint>(monitoring.Pointers);
            if (pointers.TryGetValue(position, out uint previous))
            {
                if (previous != counter)
                    throw new KeyTransparencyException("The key versions disagree at a previously verified position.");
            }
            else
            {
                ulong? parent = range.MonitoringPath(position).Where(pointers.ContainsKey).Select(id => (ulong?)id).FirstOrDefault();
                if (parent is null)
                    pointers.Add(position, counter);
                else if (pointers[parent.Value] < counter)
                    throw new KeyTransparencyException("A verified parent has a lower key version.");
            }
            monitoring = new KeyMonitoringState(commitmentIndex, proof.Pos, pointers, monitoring.Owned || forceMonitor,
                searchKey, Math.Max(monitoring.MaxObservedVersion, counter));
            monitoring = UpdateMonitoring(monitoring, size, counters);
        }
        return new KeySearchResult(value, verifiedHead, monitoring, position);
    }

    /// <summary>Verifies all requested monitoring proofs and returns updated state after authenticating the tree head.</summary>
    public KeyMonitorResult VerifyMonitor(MonitorRequest request, MonitorResponse response,
        IReadOnlyDictionary<ByteString, KeyMonitoringState> monitoring, VerifiedTreeHead distinguished,
        DateTimeOffset now, VerifiedTreeHead? last = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(monitoring);
        ArgumentNullException.ThrowIfNull(distinguished);
        if (request.Keys.Count != response.Proofs.Count)
            throw new KeyTransparencyException("The monitoring response has the wrong number of key proofs.");
        var head = response.TreeHead?.TreeHead ?? throw new KeyTransparencyException("Missing monitoring tree head.");
        LeftBalancedTree.ValidateSize(head.TreeSize);
        var leaves = new SortedDictionary<ulong, byte[]>();
        var steps = new Dictionary<ByteString, (KeyMonitoringState State, Dictionary<ulong, uint> Counters)>();
        for (int i = 0; i < request.Keys.Count; i++)
        {
            MonitorKey key = request.Keys[i];
            if (!monitoring.TryGetValue(key.SearchKey, out var state) || !state.Index.Equals(key.CommitmentIndex))
                throw new KeyTransparencyException("The requested key has no matching monitoring state.");
            var range = new ImplicitTree(state.Position, head.TreeSize);
            IReadOnlyList<ulong> positions = range.FullMonitoringPath(key.EntryPosition);
            MonitorProof proof = response.Proofs[i];
            if (positions.Count != proof.Steps.Count)
                throw new KeyTransparencyException("The monitoring proof has the wrong number of steps.");
            var counters = new Dictionary<ulong, uint>();
            for (int j = 0; j < positions.Count; j++)
            {
                ulong id = positions[j];
                ProofStep step = proof.Steps[j];
                byte[] leaf = MerkleProof.Leaf(state.Index.Span, state.Position, step);
                if (leaves.TryGetValue(id, out byte[]? other) && !leaf.AsSpan().SequenceEqual(other))
                    throw new KeyTransparencyException("Monitoring proofs disagree on a shared leaf.");
                leaves[id] = leaf;
                counters.Add(id, step.Prefix.Counter);
            }
            if (!steps.TryAdd(key.SearchKey, (state, counters)))
                throw new KeyTransparencyException("Duplicate monitoring key.");
        }

        byte[] root = leaves.Count != 0
            ? MerkleProof.Inclusion(head.TreeSize, leaves, response.Inclusion)
            : response.Inclusion.Count == 1
                ? MerkleProof.Hash(response.Inclusion[0]).ToArray()
                : throw new KeyTransparencyException("An empty monitoring proof must contain the tree root.");
        VerifiedTreeHead verified = VerifyFullHead(response.TreeHead, root, last, distinguished, now);
        var updated = new Dictionary<ByteString, KeyMonitoringState>();
        foreach ((ByteString key, var item) in steps)
        {
            ulong size = head.TreeSize;
            if (key.Equals(DistinguishedKey))
            {
                if (request.Consistency is not { HasLast: true } consistency || consistency.Last > size)
                    throw new KeyTransparencyException("A valid consistency size is required for the distinguished key.");
                size = consistency.Last;
            }
            updated.Add(key, UpdateMonitoring(item.State, size, item.Counters, key));
        }
        return new KeyMonitorResult(verified, new ReadOnlyDictionary<ByteString, KeyMonitoringState>(updated));
    }

    internal static KeyMonitoringState UpdateMonitoring(KeyMonitoringState data, ulong size,
        Dictionary<ulong, uint> counters, ByteString? searchKey = null)
    {
        var range = new ImplicitTree(data.Position, size);
        var pointers = new Dictionary<ulong, uint>();
        foreach ((ulong position, uint counter) in data.Pointers)
        {
            ulong updatedPosition = position;
            uint updatedCounter = counter;
            foreach (ulong ancestor in range.MonitoringPath(position))
            {
                if (!counters.TryGetValue(ancestor, out uint candidate))
                    break;
                if (candidate < counter)
                    throw new KeyTransparencyException("A monitoring proof has a lower key version than previously verified.");
                updatedPosition = ancestor;
                updatedCounter = candidate;
            }
            if (pointers.TryGetValue(updatedPosition, out uint existing) && existing != updatedCounter)
                throw new KeyTransparencyException("Monitoring proofs disagree on a key version.");
            pointers[updatedPosition] = updatedCounter;
        }
        return new KeyMonitoringState(data.Index, data.Position, pointers, data.Owned, searchKey ?? data.SearchKey,
            Math.Max(data.MaxObservedVersion, counters.Values.DefaultIfEmpty().Max()));
    }

    private VerifiedTreeHead VerifyFullHead(FullTreeHead full, byte[] root, VerifiedTreeHead? last,
        VerifiedTreeHead? distinguished, DateTimeOffset now)
    {
        TreeHead head = full.TreeHead;
        VerifyBaseline(head, root, full.Last, last);
        VerifyBaseline(head, root, full.Distinguished, distinguished);
        CheckTimestamp(head.Timestamp, now, 1);

        foreach (byte[] key in auditors)
        {
            Signature signature = full.TreeHead.Signatures.FirstOrDefault(sig => sig.AuditorPublicKey.Span.SequenceEqual(key))
                ?? throw new KeyTransparencyException("Missing server signature for a configured auditor.");
            VerifySignature(head.TreeSize, head.Timestamp, root, signingKey, key, signature.Signature_);

            FullAuditorTreeHead auditor = full.FullAuditorTreeHeads.FirstOrDefault(item => item.PublicKey.Span.SequenceEqual(key))
                ?? throw new KeyTransparencyException("Missing signed head for a configured auditor.");
            var auditorHead = auditor.TreeHead ?? throw new KeyTransparencyException("Missing auditor tree head.");
            CheckTimestamp(auditorHead.Timestamp, now, 7);
            ulong auditorSize = auditorHead.TreeSize;
            if (auditorSize > head.TreeSize || head.TreeSize - auditorSize > 10_000_000)
                throw new KeyTransparencyException("The auditor tree size is outside the expected range.");

            if (auditorSize < head.TreeSize)
            {
                byte[] auditorRoot = MerkleProof.Hash(auditor.RootValue).ToArray();
                MerkleProof.VerifyConsistency(auditorSize, head.TreeSize, auditor.Consistency, auditorRoot, root);
                VerifySignature(auditorSize, auditorHead.Timestamp, auditorRoot, key, key, auditorHead.Signature);
            }
            else
            {
                if (auditor.HasRootValue || auditor.Consistency.Count != 0)
                    throw new KeyTransparencyException("Unexpected root or proof for an auditor head at the latest size.");
                VerifySignature(auditorSize, auditorHead.Timestamp, root, key, key, auditorHead.Signature);
            }
        }
        return new VerifiedTreeHead(head, ByteString.CopyFrom(root));
    }

    private static void VerifyBaseline(TreeHead head, ReadOnlySpan<byte> root, IList<ByteString> proof, VerifiedTreeHead? baseline)
    {
        if (baseline is null || baseline.Size == head.TreeSize)
        {
            if (proof.Count != 0)
                throw new KeyTransparencyException("Unexpected consistency proof.");
            if (baseline is not null && (baseline.Timestamp != head.Timestamp || !baseline.Root.Span.SequenceEqual(root)))
                throw new KeyTransparencyException("The tree head conflicts with a previous head at the same size.");
        }
        else
        {
            if (baseline.Timestamp > head.Timestamp || baseline.Size > head.TreeSize)
                throw new KeyTransparencyException("The tree head precedes the stored baseline.");
            MerkleProof.VerifyConsistency(baseline.Size, head.TreeSize, proof, baseline.Root.Span, root);
        }
    }

    private void VerifySignature(ulong size, long timestamp, byte[] root, byte[] verifier, byte[] auditor, ByteString signature)
    {
        byte[] header = new byte[153];
        header[2] = 3;
        header[4] = header[38] = header[72] = 32;
        signingKey.CopyTo(header, 5);
        vrfKey.Bytes.CopyTo(header.AsSpan(39));
        auditor.CopyTo(header, 73);
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(105), size);
        BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(113), timestamp);
        root.CopyTo(header, 121);
        if (signature.Length != 64 || !Ed25519.Verify(signature.ToByteArray(), 0, verifier, 0, header, 0, header.Length))
            throw new KeyTransparencyException("The tree head signature did not verify.");
    }

    private static void CheckTimestamp(long timestamp, DateTimeOffset now, int maximumDaysBehind)
    {
        const long day = 86_400_000;
        long current = now.ToUnixTimeMilliseconds();
        if (timestamp < current - maximumDaysBehind * day || timestamp > current + day)
            throw new KeyTransparencyException("The tree head timestamp is outside the expected range.");
    }
}
