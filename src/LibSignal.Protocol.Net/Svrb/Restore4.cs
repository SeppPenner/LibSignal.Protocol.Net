// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/svrb/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Crypto.Ristretto;
using LibSignal.Svrb.Proto;
using Status = LibSignal.Svrb.Proto.Response4.Types.Status;

namespace LibSignal.Svrb;

/// <summary>The first round of a version 4 secure backup recovery.</summary>
public sealed class Restore1 : IDisposable
{
    private readonly ulong[] serverIds;
    private readonly byte[] input;
    private readonly byte[] blinded;
    private Scalar blind;
    private bool consumed;

    /// <summary>Creates a blinded restore request for each server.</summary>
    public Restore1(IReadOnlyList<ulong> serverIds, ReadOnlySpan<byte> password)
    {
        ArgumentOutOfRangeException.ThrowIfZero(serverIds.Count);
        this.serverIds = serverIds.ToArray();
        input = SvrbProtocol.PasswordInput(password);
        do
        {
            blind = SvrbProtocol.RandomScalar();
        } while (blind.Equals(Scalar.Zero));
        blinded = (RistrettoPoint.FromUniformBytes(input) * blind).Encode();
        byte[] request = new Request4
        {
            Restore1 = new Request4.Types.Restore1 { Blinded = ByteString.CopyFrom(blinded) },
        }.ToByteArray();
        Requests = Array.AsReadOnly(Enumerable.Repeat<ReadOnlyMemory<byte>>(request, serverIds.Count).ToArray());
    }

    /// <summary>Gets the blinded requests in server order.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Requests { get; }

    /// <summary>Processes the responses and creates per-server proofs bound to the corresponding Noise handshake.</summary>
    public Restore2 Continue(IReadOnlyList<ReadOnlyMemory<byte>> responses, IReadOnlyList<ReadOnlyMemory<byte>> handshakeHashes)
    {
        ObjectDisposedException.ThrowIf(consumed, this);
        try
        {
            return ContinueCore(responses, handshakeHashes);
        }
        finally
        {
            Dispose();
        }
    }

    private Restore2 ContinueCore(IReadOnlyList<ReadOnlyMemory<byte>> responses,
        IReadOnlyList<ReadOnlyMemory<byte>> handshakeHashes)
    {
        if (responses.Count != serverIds.Length || handshakeHashes.Count != serverIds.Length)
            throw new SvrbException(SvrbError.NumServers);
        var parsed = responses.Select(bytes => SvrbProtocol.Parse(bytes).Restore1 ??
            throw new SvrbException(SvrbError.BadResponse)).ToArray();
        uint? tries = parsed.Where(r => r.Status is Status.Ok or Status.Error).Select(r => (uint?)r.TriesRemaining).Min();
        try
        {
            foreach (var response in parsed)
                SvrbProtocol.CheckStatus(response.Status);
        }
        catch (SvrbException error) when (tries is not null)
        {
            throw new SvrbException(SvrbError.RestoreFailed, tries, inner: error);
        }

        var common = parsed.SelectMany(r => r.Auth).GroupBy(a => a.Version)
            .OrderBy(v => v.Key).FirstOrDefault(v => v.Count() == serverIds.Length)
            ?? throw new SvrbException(SvrbError.NoUsableVersion);
        uint version = common.Key;
        RistrettoPoint sum = RistrettoPoint.Identity;
        foreach (var response in parsed)
        {
            var auth = response.Auth.FirstOrDefault(a => a.Version == version)
                ?? throw new SvrbException(SvrbError.NoUsableVersion);
            if (!RistrettoPoint.TryDecode(auth.Element.Span, out RistrettoPoint? point))
                throw new SvrbException(SvrbError.BadResponse);
            sum += point;
        }

        RistrettoPoint authPoint = sum * blind.Invert();
        byte[] authSecret = SvrbProtocol.AuthSecret(input, authPoint);
        try
        {
            Scalar random = SvrbProtocol.RandomScalar();
            byte[] proofPoint = (RistrettoPoint.BasePoint * random).Encode();
            var requests = new ReadOnlyMemory<byte>[serverIds.Length];
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            Span<byte> digest = stackalloc byte[64];
            for (int i = 0; i < requests.Length; i++)
            {
                hash.AppendData(proofPoint);
                hash.AppendData(blinded);
                hash.AppendData(handshakeHashes[i].Span);
                hash.GetHashAndReset(digest);
                Scalar challenge = Scalar.FromBytesModOrderWide(digest);
                Scalar proof = SvrbProtocol.AuthorizationScalar(authSecret, serverIds[i]) * challenge + random;
                requests[i] = new Request4
                {
                    Restore2 = new Request4.Types.Restore2
                    {
                        AuthPoint = ByteString.CopyFrom(proofPoint),
                        AuthScalar = ByteString.CopyFrom(proof.ToBytes()),
                        Version = version,
                    },
                }.ToByteArray();
            }
            return new Restore2(requests, authSecret, tries!.Value);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(authSecret);
            throw;
        }
    }

    /// <summary>Erases the password-derived input and invalidates the first round state.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(input);
        blind = Scalar.Zero;
        consumed = true;
    }
}

/// <summary>The final round of a version 4 secure backup recovery.</summary>
public sealed class Restore2 : IDisposable
{
    private readonly byte[] auth;
    private bool consumed;

    internal Restore2(ReadOnlyMemory<byte>[] requests, byte[] auth, uint triesRemaining)
    {
        Requests = Array.AsReadOnly(requests);
        this.auth = auth;
        TriesRemaining = triesRemaining;
    }

    /// <summary>Gets the proof requests in server order.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Requests { get; }
    /// <summary>Gets the minimum number of remaining attempts reported in the first round.</summary>
    public uint TriesRemaining { get; }

    /// <summary>Reassembles the encryption key from successful second-round responses.</summary>
    public byte[] Finish(IReadOnlyList<ReadOnlyMemory<byte>> responses)
    {
        ObjectDisposedException.ThrowIf(consumed, this);
        Span<byte> shares = stackalloc byte[32];
        shares.Clear();
        try
        {
            if (responses.Count != Requests.Count)
                throw new SvrbException(SvrbError.NumServers);
            var parsed = responses.Select(bytes => SvrbProtocol.Parse(bytes).Restore2 ??
                throw new SvrbException(SvrbError.BadResponse)).ToArray();
            if (parsed.Any(r => r.Status != Status.Ok))
                throw new SvrbException(SvrbError.RestoreFailed, TriesRemaining);
            foreach (var response in parsed)
            {
                if (response.EncryptionSecretshare.Length != 32)
                    throw new SvrbException(SvrbError.BadResponse);
                SvrbProtocol.Xor(response.EncryptionSecretshare.Span, shares);
            }
            return SvrbProtocol.EncryptionKey(shares, auth);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shares);
            Dispose();
        }
    }

    /// <summary>Erases the recovery authorization secret and invalidates the second round state.</summary>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(auth);
        consumed = true;
    }
}
