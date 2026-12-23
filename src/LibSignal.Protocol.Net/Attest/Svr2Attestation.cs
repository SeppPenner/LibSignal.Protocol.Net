// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/svr2.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using Google.Protobuf;
using LibSignal.Attest.Noise;
using LibSignal.Attest.Proto.Svr;

namespace LibSignal.Attest;

/// <summary>The fields expected in an attested Raft group configuration.</summary>
/// <param name="MinVotingReplicas">The minimum number of voting replicas.</param>
/// <param name="MaxVotingReplicas">The maximum number of voting replicas.</param>
/// <param name="SuperMajority">The number of votes needed in addition to the quorum for a supermajority.</param>
/// <param name="GroupId">The unique Raft group identifier.</param>
/// <param name="DatabaseVersion">The database protocol version.</param>
/// <param name="AttestationTimeout">The attestation timeout in seconds.</param>
/// <param name="Simulated">Whether the group runs on a simulated enclave.</param>
public sealed record RaftConfig(uint MinVotingReplicas, uint MaxVotingReplicas, uint SuperMajority, ulong GroupId,
    int DatabaseVersion, uint AttestationTimeout, bool Simulated)
{
    /// <summary>Creates a configuration from the wire representation.</summary>
    public static RaftConfig FromProtobuf(RaftGroupConfig value) => new(value.MinVotingReplicas, value.MaxVotingReplicas,
        value.SuperMajority, value.GroupId, (int)value.DbVersion, value.AttestationTimeout, value.Simulated);

    /// <summary>Creates the corresponding wire message.</summary>
    public RaftGroupConfig ToProtobuf() => new()
    {
        MinVotingReplicas = MinVotingReplicas,
        MaxVotingReplicas = MaxVotingReplicas,
        SuperMajority = SuperMajority,
        GroupId = GroupId,
        DbVersion = (DatabaseVersion)DatabaseVersion,
        AttestationTimeout = AttestationTimeout,
        Simulated = Simulated,
    };
}

/// <summary>Validates Secure Value Recovery SGX evidence and its Raft group configuration.</summary>
public static class Svr2Attestation
{
    /// <summary>Returns the upstream Raft group ID for a known SVR2 enclave.</summary>
    public static ulong? LookupGroupId(ReadOnlySpan<byte> measurement) => EnclaveConstants.Svr2Config(measurement)?.GroupId;

    /// <summary>Starts a hybrid Noise handshake using upstream settings for a known SVR2 enclave.</summary>
    public static EnclaveHandshake Start(ReadOnlySpan<byte> measurement, ReadOnlySpan<byte> attestation, DateTimeOffset now) =>
        Start(measurement, attestation, now, EnclaveConstants.Svr2Config(measurement) ??
            throw new AttestationException("Unknown SVR2 enclave measurement."));

    /// <summary>Starts a hybrid Noise handshake and verifies the caller's expected Raft configuration.</summary>
    public static EnclaveHandshake Start(ReadOnlySpan<byte> measurement, ReadOnlySpan<byte> attestation, DateTimeOffset now,
        RaftConfig expected) =>
        Start(measurement, attestation, now, expected, EnclaveConstants.Advisories(measurement));

    /// <summary>Starts a hybrid Noise handshake using an explicit Raft configuration and SGX advisory policy.</summary>
    public static EnclaveHandshake Start(ReadOnlySpan<byte> measurement, ReadOnlySpan<byte> attestation, DateTimeOffset now,
        RaftConfig expected, IReadOnlyCollection<string> acceptedAdvisories)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ClientHandshakeStart start = Parse(attestation);
        EnclaveClaims claims = EnclaveHandshake.VerifySgx(measurement, start.Evidence.Memory,
            start.Endorsement.Memory, acceptedAdvisories, now);
        claims.Validate(expected, EnclaveConstants.EnforceSvrMinimum(measurement));
        return new EnclaveHandshake(claims, NoisePattern.NkHfs);
    }

    internal static ClientHandshakeStart Parse(ReadOnlySpan<byte> attestation)
    {
        try
        {
            return ClientHandshakeStart.Parser.ParseFrom(attestation);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new AttestationException("Invalid SVR handshake start.", error);
        }
    }
}
