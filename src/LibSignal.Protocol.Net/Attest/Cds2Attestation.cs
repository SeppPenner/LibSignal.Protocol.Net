// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/cds2.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using Google.Protobuf;
using LibSignal.Attest.Dcap;
using LibSignal.Attest.Noise;
using LibSignal.Attest.Proto.Cds2;

namespace LibSignal.Attest;

/// <summary>Validates contact discovery enclave evidence and starts a hybrid Noise handshake.</summary>
public static class Cds2Attestation
{
    /// <summary>Authenticates a CDSI handshake start against its expected enclave measurement.</summary>
    public static EnclaveHandshake Start(ReadOnlySpan<byte> measurement, ReadOnlySpan<byte> attestation, DateTimeOffset now) =>
        Start(measurement, attestation, EnclaveConstants.Advisories(measurement), now);

    /// <summary>Authenticates a CDSI handshake start using the caller's accepted SGX advisories.</summary>
    public static EnclaveHandshake Start(ReadOnlySpan<byte> measurement, ReadOnlySpan<byte> attestation,
        IReadOnlyCollection<string> acceptedAdvisories, DateTimeOffset now)
    {
        ClientHandshakeStart start = Parse(attestation);
        return new EnclaveHandshake(EnclaveHandshake.VerifySgx(measurement, start.Evidence.Memory,
            start.Endorsement.Memory, acceptedAdvisories, now), NoisePattern.NkHfs);
    }

    /// <summary>Extracts untrusted expiry and issuance metrics from a CDSI handshake start.</summary>
    public static IReadOnlyDictionary<string, long> ExtractMetrics(ReadOnlySpan<byte> attestation)
    {
        ClientHandshakeStart start = Parse(attestation);
        return SgxAttestation.ExtractMetrics(start.Evidence.Memory, start.Endorsement.Memory);
    }

    private static ClientHandshakeStart Parse(ReadOnlySpan<byte> attestation)
    {
        try
        {
            return ClientHandshakeStart.Parser.ParseFrom(attestation);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new AttestationException("Invalid CDSI handshake start.", error);
        }
    }
}
