// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/svrb/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Crypto.Ristretto;
using LibSignal.Svrb;
using LibSignal.Svrb.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Backup4 = LibSignal.Svrb.Backup4;
using Status = LibSignal.Svrb.Proto.Response4.Types.Status;

namespace LibSignal.Protocol.Net.Tests.Svrb;

/// <summary>Exercises the upstream sharing and create-to-restore recovery scenarios.</summary>
[TestClass]
public sealed class SvrbTests
{
    /// <summary>Checks additive scalar shares and XOR byte shares for the sizes used by the upstream property tests.</summary>
    [TestMethod]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(8)]
    [DataRow(9)]
    public void Shares(int count)
    {
        Scalar scalar = SvrbProtocol.RandomScalar();
        Scalar[] scalars = SvrbProtocol.ShareScalar(count, scalar);
        Assert.HasCount(count, scalars);
        Assert.AreEqual(scalar, scalars.Aggregate(Scalar.Zero, (a, b) => a + b));
        byte[] secret = RandomNumberGenerator.GetBytes(32);
        byte[][] bytes = SvrbProtocol.ShareBytes(count, secret);
        Assert.HasCount(count, bytes);
        byte[] summed = new byte[32];
        foreach (byte[] part in bytes)
            SvrbProtocol.Xor(part, summed);
        CollectionAssert.AreEqual(secret, summed);
    }

    /// <summary>Checks the upstream encryption key derivation vector.</summary>
    [TestMethod]
    public void OutputToEncryption()
    {
        byte[] expected = Convert.FromHexString("fd8d53d811528ba9510759ec665dacf31b747f5a94a58f4b84f5d5f40458b9e8");
        CollectionAssert.AreEqual(expected, SvrbProtocol.EncryptionKey(new byte[32], Enumerable.Repeat((byte)1, 32).ToArray()));
    }

    /// <summary>Creates a backup and recovers it from three server responses bound to distinct handshakes.</summary>
    [TestMethod]
    public void FullCreateRestore()
    {
        ulong[] ids = [1, 2, 3];
        byte[] password = Enumerable.Repeat((byte)2, 67).ToArray();
        Backup4 created = Backup4.Create(ids, password, 10);
        Backup4 backup = Backup4.FromProtobuf(created.ToProtobuf());
        var servers = backup.Requests.Select(b => new FakeServer(Request4.Parser.ParseFrom(b.Span).Create)).ToArray();
        ReadOnlyMemory<byte>[] handshakes = ids.Select(id => (ReadOnlyMemory<byte>)Enumerable.Repeat((byte)id, 32).ToArray()).ToArray();
        using var restore = new Restore1(ids, password);
        ReadOnlyMemory<byte>[] round1 = servers.Zip(restore.Requests, (server, request) => server.Start(request)).ToArray();
        using Restore2 continuation = restore.Continue(round1, handshakes);
        ReadOnlyMemory<byte>[] round2 = Enumerable.Range(0, servers.Length)
            .Select(i => servers[i].Complete(continuation.Requests[i], handshakes[i].Span)).ToArray();
        Assert.AreEqual(9u, continuation.TriesRemaining);
        CollectionAssert.AreEqual(backup.Output.ToArray(), continuation.Finish(round2));
    }

    internal sealed class FakeServer(Request4.Types.Create create)
    {
        private readonly RistrettoPoint userHash = RistrettoPoint.FromUniformBytes(Enumerable.Repeat((byte)1, 64).ToArray());
        private ByteString blinded = ByteString.Empty;
        private uint tries = create.MaxTries;

        internal uint Tries => tries;

        internal ReadOnlyMemory<byte> Start(ReadOnlyMemory<byte> request)
        {
            blinded = Request4.Parser.ParseFrom(request.Span).Restore1.Blinded;
            RistrettoPoint result = RistrettoPoint.Decode(blinded.Span) * ParseScalar(create.OprfSecretshare) +
                userHash * ParseScalar(create.ZeroSecretshare);
            return new Response4
            {
                Restore1 = new Response4.Types.Restore1
                {
                    Status = Status.Ok,
                    TriesRemaining = --tries,
                    Auth = { new Response4.Types.Restore1.Types.Auth { Version = create.Version, Element = ByteString.CopyFrom(result.Encode()) } },
                },
            }.ToByteArray();
        }

        internal ReadOnlyMemory<byte> Complete(ReadOnlyMemory<byte> request, ReadOnlySpan<byte> handshake)
        {
            Request4.Types.Restore2 restore = Request4.Parser.ParseFrom(request.Span).Restore2;
            Assert.AreEqual(create.Version, restore.Version);
            byte[] challenge = SHA512.HashData([.. restore.AuthPoint.Span, .. blinded.Span, .. handshake]);
            RistrettoPoint left = RistrettoPoint.BasePoint * ParseScalar(restore.AuthScalar);
            RistrettoPoint right = RistrettoPoint.Decode(create.AuthCommitment.Span) * Scalar.FromBytesModOrderWide(challenge) +
                RistrettoPoint.Decode(restore.AuthPoint.Span);
            Assert.AreEqual(left, right);
            return new Response4
            {
                Restore2 = new Response4.Types.Restore2
                {
                    Status = Status.Ok,
                    EncryptionSecretshare = create.EncryptionSecretshare,
                },
            }.ToByteArray();
        }

        private static Scalar ParseScalar(ByteString bytes)
        {
            Assert.IsTrue(Scalar.TryFromCanonicalBytes(bytes.Span, out Scalar scalar));
            return scalar;
        }
    }
}
