// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System.Net;
using System.Net.Sockets;

namespace LibSignal.Net;

/// <summary>Identifies the resolver that supplied a connection's address.</summary>
public enum SignalDnsSource
{
    /// <summary>The destination was supplied as an IP address.</summary>
    Literal,
    /// <summary>The operating system resolved the host name.</summary>
    SystemLookup,
    /// <summary>A DNS-over-HTTPS lookup resolved the host name.</summary>
    DnsOverHttpsLookup,
    /// <summary>The address came from the DNS cache.</summary>
    Cache,
    /// <summary>The address came from the environment's static fallback.</summary>
    Static,
}

/// <summary>Describes the route that established a chat connection.</summary>
/// <param name="Route">The route name, such as direct, proxyf, proxyg, or tlsproxy.</param>
/// <param name="DnsSource">The source of the address used to open the route.</param>
/// <param name="Address">The connected peer address or the host name when its address is unavailable.</param>
public sealed record SignalConnectionInfo(string Route, SignalDnsSource DnsSource, string Address)
{
    /// <summary>Formats the route, resolver and address family for diagnostic logging.</summary>
    public override string ToString()
    {
        string family = IPAddress.TryParse(Address, out IPAddress? address) ? address.AddressFamily switch
        {
            AddressFamily.InterNetwork => "V4",
            AddressFamily.InterNetworkV6 => "V6",
            _ => "Unknown",
        } : "Unknown";
        return $"route={Route};dns_source={DnsSource.ToString().ToLowerInvariant()};ip_type={family}";
    }
}
