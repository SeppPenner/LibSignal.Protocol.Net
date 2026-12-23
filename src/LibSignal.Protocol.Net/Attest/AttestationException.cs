// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/error.rs and rust/attest/src/enclave.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Cryptography;

namespace LibSignal.Attest;

/// <summary>Indicates that enclave evidence or its accompanying collateral failed validation.</summary>
public sealed class AttestationException : CryptographicException
{
    internal AttestationException(string message, Exception? inner = null) : base(message, inner) { }
}
