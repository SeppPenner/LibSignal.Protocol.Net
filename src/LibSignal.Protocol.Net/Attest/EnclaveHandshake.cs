// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/enclave.rs and rust/attest/src/sgx_session.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Attest.Dcap;
using LibSignal.Attest.Noise;
using LibSignal.Attest.Proto.Svr;

namespace LibSignal.Attest;

/// <summary>Starts a Noise connection using a public key obtained from verified enclave evidence.</summary>
public sealed class EnclaveHandshake : IDisposable
{
    private readonly NoiseHandshake noise;
    private readonly byte[] initialRequest;

    internal EnclaveHandshake(EnclaveClaims claims, NoisePattern pattern)
    {
        if (claims.PublicKey.Length != 32)
            throw new AttestationException("The attested enclave public key must have 32 bytes.");
        noise = new NoiseHandshake(pattern, initiator: true, claims.PublicKey);
        try
        {
            initialRequest = noise.Write([]);
        }
        catch
        {
            noise.Dispose();
            throw;
        }
    }

    /// <summary>Starts a Noise NK-HFS handshake using a preconfigured responder key.</summary>
    /// <remarks>Use this policy for a private endpoint with a key distributed out of band. The peer sends
    /// its raw 32-byte key as the first frame. Use SGX or Nitro attestation for endpoints that require attested code.</remarks>
    public static EnclaveHandshake StartWithPinnedKey(ReadOnlySpan<byte> advertisedKey, ReadOnlySpan<byte> trustedKey)
    {
        if (trustedKey.Length != 32 || !CryptographicOperations.FixedTimeEquals(advertisedKey, trustedKey))
            throw new AttestationException("The enclave did not advertise the configured responder key.");
        return new EnclaveHandshake(new EnclaveClaims(trustedKey.ToArray(), null, null), NoisePattern.NkHfs);
    }

    /// <summary>Returns the initial Noise packet to send after validating attestation.</summary>
    public byte[] GetInitialRequest() => (byte[])initialRequest.Clone();

    /// <summary>Authenticates the response and derives transport keys for the enclave connection.</summary>
    public ClientConnection Complete(ReadOnlySpan<byte> response)
    {
        try
        {
            if (noise.Read(response).Length != 0)
                throw new AttestationException("Unexpected payload in the enclave handshake response.");
            return noise.Complete();
        }
        finally
        {
            noise.Dispose();
        }
    }

    internal static EnclaveClaims VerifySgx(ReadOnlySpan<byte> measurement, ReadOnlyMemory<byte> evidence,
        ReadOnlyMemory<byte> endorsements, IReadOnlyCollection<string> advisories, DateTimeOffset now,
        bool allowHistoricFixture = false)
    {
        if (measurement.Length != 32 || evidence.IsEmpty || endorsements.IsEmpty)
            throw new AttestationException("Missing or malformed SGX measurement, evidence, or endorsements.");
        return EnclaveClaims.FromCustom(SgxAttestation.Verify(evidence, endorsements, measurement, advisories,
            now.AddDays(1), allowHistoricFixture));
    }

    /// <summary>Releases the handshake if the connection attempt is abandoned.</summary>
    public void Dispose() => noise.Dispose();
}

internal sealed record EnclaveClaims(byte[] PublicKey, RaftGroupConfig? Config, MinimumLimits? MinimumLimits)
{
    internal static EnclaveClaims FromCustom(IReadOnlyDictionary<string, byte[]> claims)
    {
        if (!claims.TryGetValue("pk", out byte[]? key))
            throw new AttestationException("The attestation claims omit the enclave public key.");
        try
        {
            return new EnclaveClaims(key,
                claims.TryGetValue("config", out byte[]? config) ? RaftGroupConfig.Parser.ParseFrom(config) : null,
                claims.TryGetValue("minimum_limits", out byte[]? limits) ? Proto.Svr.MinimumLimits.Parser.ParseFrom(limits) : null);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new AttestationException("Invalid enclave configuration claim.", error);
        }
    }

    internal void Validate(RaftConfig expected, bool enforceSgxMinimum)
    {
        if (Config is null || expected != RaftConfig.FromProtobuf(Config))
            throw new AttestationException("The attested Raft configuration does not match the expected group.");
        if (enforceSgxMinimum && (MinimumLimits is null ||
            !MinimumLimits.Lim.TryGetValue("sgx_tcb_evaluation_data_number", out ByteString? number) ||
            number.Length != sizeof(ulong) ||
            BinaryPrimitives.ReadUInt64BigEndian(number.Span) < SgxCollateral.MinimumEvaluationNumber))
            throw new AttestationException("The attested Raft group has an insufficient SGX TCB evaluation minimum.");
    }
}
