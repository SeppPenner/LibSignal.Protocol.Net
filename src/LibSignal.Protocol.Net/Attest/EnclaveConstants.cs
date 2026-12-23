// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/constants.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;

namespace LibSignal.Attest;

internal static class EnclaveConstants
{
    internal const string Svr2Q2Production = "CED8217B26228E4B210C985786999D095C4958A94FAF37B14ACAF25C4CBB02A4";
    internal const string SvrbQ2Production = "2048E20FCD07D0992C4907E8E04C5A85F1F993D195004C7342675343CA2E524B";
    internal const string SvrQ3Staging = "0FF2D7D4EFBE7CFC24AC069A16FBA898928DBE6C40D500C8B6DA55733C727D6E";
    internal const string SvrQ3Production = "FDBBACDC0C043D0D53FE1440F62728DE0386F45AB0A275BD8F99E03A02AF355E";
    internal const string CdsiStaging = "6D9B9649FA3A337754A98059C66D48AC77AACA5299D3B27D6ED1E646C7C81C0A";
    internal const string CdsiProduction = "15637FA1E54FE655176D3DF1A9F94B87C01ED377ACAA570682DC5D72C95EF07B";
    private static readonly IReadOnlyCollection<string> Common = Array.AsReadOnly(new[] { "INTEL-SA-00615", "INTEL-SA-00657" });

    internal static IReadOnlyCollection<string> Advisories(ReadOnlySpan<byte> measurement) =>
        Convert.ToHexString(measurement) switch
        {
            Svr2Q2Production or SvrbQ2Production or SvrQ3Staging or SvrQ3Production or CdsiStaging or CdsiProduction => Common,
            _ => Array.Empty<string>(),
        };

    internal static bool EnforceSvrMinimum(ReadOnlySpan<byte> measurement) =>
        Convert.ToHexString(measurement) is not (Svr2Q2Production or SvrbQ2Production);

    internal static RaftConfig? Svr2Config(ReadOnlySpan<byte> measurement) =>
        Convert.ToHexString(measurement) switch
        {
            Svr2Q2Production => new(4, 13, 2, 11311619198250676136, 2, 604800, false),
            SvrQ3Staging => new(3, 9, 0, 12510703925871071514, 2, 604800, false),
            SvrQ3Production => new(4, 13, 2, 9849236121871729655, 2, 604800, false),
            _ => null,
        };
}
