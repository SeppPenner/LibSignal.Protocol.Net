// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/common/sho.rs (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;

namespace LibSignal.ZkGroup;

internal static class ZkGroupSho
{
    internal static ShoHmacSha256 Create(ReadOnlySpan<byte> label, ReadOnlySpan<byte> data)
    {
        var sho = new ShoHmacSha256(label);
        sho.AbsorbAndRatchet(data);
        return sho;
    }

    internal static RistrettoPoint GetSingleElligatorPoint(this ShoApi sho)
    {
        Span<byte> bytes = stackalloc byte[32];
        sho.SqueezeAndRatchet(bytes);
        return RistrettoPoint.MapToCurve(bytes);
    }
}
