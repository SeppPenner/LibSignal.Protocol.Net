// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/errors.rs and rust/net/src/connect_state.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Security.Authentication;

namespace LibSignal.Net;

/// <summary>Certificate validation failed at an untrusted self-issued certificate in the peer's TLS chain.</summary>
public sealed class SignalUntrustedCertificateException : AuthenticationException
{
    internal SignalUntrustedCertificateException(Exception inner)
        : base("The TLS peer supplied an untrusted self-issued certificate chain.", inner) { }

    internal static SignalUntrustedCertificateException? Find(Exception? error)
    {
        while (error is not null)
        {
            if (error is SignalUntrustedCertificateException certificateError)
                return certificateError;
            error = error.InnerException;
        }
        return null;
    }
}
