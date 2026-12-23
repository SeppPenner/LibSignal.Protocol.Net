// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/env.rs and rust/net/src/enclave.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using LibSignal.Attest;

namespace LibSignal.Net;

/// <summary>A service authority and the upstream static DNS fallback for it.</summary>
public sealed class SignalServiceEndpoint
{
    internal SignalServiceEndpoint(Uri address, IEnumerable<string> staticAddresses)
    {
        Address = address;
        StaticAddresses = Array.AsReadOnly(staticAddresses.Select(IPAddress.Parse).ToArray());
    }

    /// <summary>The HTTPS authority used for the Host header and TLS verification.</summary>
    public Uri Address { get; }

    /// <summary>The static addresses used when DNS resolution fails.</summary>
    public IReadOnlyList<IPAddress> StaticAddresses { get; }
}

/// <summary>Upstream service authorities and enclave policies for one Signal environment.</summary>
public sealed class SignalEnvironment
{
    /// <summary>The production configuration in libsignal v0.110.0.</summary>
    public static SignalEnvironment Production { get; } = new(
        Endpoint("grpc.chat.signal.org",
            "76.223.66.180", "15.197.251.99", "2600:9000:a507:ab6d:575d:9d9f:64af:7a5a", "2600:9000:a61f:527c:8e4a:4b48:bbfd:c9bb"),
        Endpoint("cdsi.signal.org",
            "40.122.45.194", "2603:1030:7::1"),
        Endpoint("svr2.signal.org",
            "20.236.21.158", "20.104.52.125", "20.9.45.98", "20.66.40.69", "20.119.62.85", "20.65.43.198", "13.84.216.212", "2603:1030:20e:33::6", "2603:1030:408:3::1d", "2603:1030:b:2a::12", "2603:1030:803:4::65", "2a01:111:f100:3000::a83e:1208", "2603:1030:c04:1e::31c", "2603:1030:f00::17"),
        Endpoint("svrb.signal.org",
            "4.151.136.48", "20.232.191.209", "135.119.74.80", "172.200.87.186", "20.63.12.55", "20.66.41.177", "20.114.45.6", "2603:1030:20c:6::166", "2603:1030:408:6::e5", "2603:1030:7:5::22", "2a01:111:f100:4001::4625:a047", "2a01:111:f100:3000::a83e:14da", "2603:1030:c02:5::632", "2603:1030:f00:3::27"),
        Endpoint("bts.signal.org",
            "75.2.91.98"), false);

    /// <summary>The staging configuration in libsignal v0.110.0.</summary>
    public static SignalEnvironment Staging { get; } = new(
        Endpoint("grpc.chat.staging.signal.org",
            "99.83.186.178", "166.117.39.117", "2600:9000:a61f:527c:a456:24e3:e151:80d", "2600:9000:a507:ab6d:8674:deea:e137:6b31"),
        Endpoint("cdsi.staging.signal.org",
            "104.43.162.137", "2603:1030:7::732"),
        Endpoint("svr2.staging.signal.org",
            "104.43.134.192", "20.253.229.239", "157.55.188.67", "20.127.86.118", "20.186.175.196", "2603:1030:20e:31::20e", "2603:1030:403:29::7f", "2603:1030:b:2c::26", "2603:1030:800:5::bfee:ab23", "2603:1030:a04:16::3a"),
        Endpoint("svrb.staging.signal.org",
            "20.45.59.200", "132.196.9.248", "52.225.216.56", "20.66.46.240", "172.178.57.240", "2a01:111:f100:2004::8975:6ea4", "2603:1030:408:7::31", "2603:1030:b:29::8f", "2603:1030:800:5::bfee:ab24", "2603:1030:a04:26::82"),
        Endpoint("bts.staging.signal.org",
            "75.2.86.85", "99.83.239.137"), true);

    /// <summary>The chat service authority.</summary>
    public SignalServiceEndpoint Chat { get; }

    /// <summary>The contact discovery service authority.</summary>
    public SignalServiceEndpoint Cdsi { get; }

    /// <summary>The Secure Value Recovery 2 service authority.</summary>
    public SignalServiceEndpoint Svr2 { get; }

    /// <summary>The secure backup recovery service authority.</summary>
    public SignalServiceEndpoint Svrb { get; }

    /// <summary>The backup transfer service authority.</summary>
    public SignalServiceEndpoint BackupTransfer { get; }

    internal string CdsiMeasurement { get; }
    internal string Svr2Measurement { get; }
    internal string? PreviousSvr2Measurement { get; }
    internal IReadOnlyList<(string Measurement, RaftConfig Config)> SvrbEnclaves { get; }

    private SignalEnvironment(SignalServiceEndpoint chat, SignalServiceEndpoint cdsi,
        SignalServiceEndpoint svr2, SignalServiceEndpoint svrb, SignalServiceEndpoint backupTransfer, bool staging)
    {
        Chat = chat;
        Cdsi = cdsi;
        Svr2 = svr2;
        Svrb = svrb;
        BackupTransfer = backupTransfer;
        CdsiMeasurement = staging ? EnclaveConstants.CdsiStaging : EnclaveConstants.CdsiProduction;
        Svr2Measurement = staging ? EnclaveConstants.SvrQ3Staging : EnclaveConstants.SvrQ3Production;
        PreviousSvr2Measurement = staging ? null : EnclaveConstants.Svr2Q2Production;
        SvrbEnclaves = staging
            ? [(EnclaveConstants.SvrQ3Staging, new RaftConfig(3, 9, 0, 13648120821105181316, 4, 604800, false))]
            :
            [
                (EnclaveConstants.SvrQ3Production, new RaftConfig(4, 13, 2, 14899358270260239030, 4, 604800, false)),
                (EnclaveConstants.SvrbQ2Production, new RaftConfig(4, 13, 2, 15457520608692442134, 4, 604800, false)),
            ];
    }

    private static SignalServiceEndpoint Endpoint(string host, params string[] staticAddresses) =>
        new(new Uri("https://" + host), staticAddresses);
}
