// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route/proxy.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Mode = LibSignal.Net.SignalSockets.ProxyMode;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks proxy settings used by the normal managed route connector.</summary>
[TestClass]
public sealed class SignalProxyConfigurationTests
{
    /// <summary>Parses the original Signal TLS proxy hostname and port cases.</summary>
    [TestMethod]
    [DataRow("proxy.example", null)]
    [DataRow("proxy.example", 4433)]
    [DataRow("127.0.0.1", null)]
    [DataRow("127.0.0.1", 4433)]
    [DataRow("[::1]", null)]
    [DataRow("[::1]", 4433)]
    [DataRow("::1", null)]
    public void SignalTlsRoutes(string host, int? port)
    {
        Check("org.signal.tls", host, port, null, null, Mode.SignalTls, 443, false);
        Assert.AreSame(SignalTlsPolicy.SystemTrust, new SignalNetworkOptions().ProxyTls);
    }

    /// <summary>Selects the development-only transparent TCP route and its default port.</summary>
    [TestMethod]
    [DataRow(null)]
    [DataRow(8080)]
    public void SignalTcpRoutes(int? port)
    {
        var address = new UriBuilder("org.signal.tls", "proxy.example", port ?? -1) { UserName = "UNENCRYPTED_FOR_TESTING" }.Uri;
        var route = SignalSockets.ParseProxyAddress(address, allowUnencrypted: true);
        Assert.AreEqual(Mode.SignalTcp, route.Mode);
        Assert.AreEqual("proxy.example", route.Host);
        Assert.AreEqual(port ?? 80, route.Port);
        Assert.IsNull(route.Credentials);
        Assert.IsFalse(route.ResolveTargetLocally);
        Assert.ThrowsExactly<ArgumentException>(() => SignalSockets.ParseProxyAddress(address));
    }

    /// <summary>Decodes HTTP and HTTPS proxy settings and delegates target DNS to the proxy.</summary>
    [TestMethod]
    [DataRow("http", "proxy.example", null, null, null)]
    [DataRow("https", "proxy.example", null, null, null)]
    [DataRow("http", "proxy.example", 4433, null, null)]
    [DataRow("https", "proxy.example", 4433, null, null)]
    [DataRow("http", "proxy.example", null, "user", "")]
    [DataRow("http", "proxy.example", null, "user", "pass")]
    [DataRow("http", "127.0.0.1", null, null, null)]
    [DataRow("http", "127.0.0.1", 4433, null, null)]
    [DataRow("http", "::1", null, null, null)]
    [DataRow("http", "[::1]", null, null, null)]
    public void HttpRoutes(string scheme, string host, int? port, string? user, string? password) =>
        Check(scheme, host, port, user, password, scheme == "https" ? Mode.Https : Mode.Http, scheme == "https" ? 443 : 80, false);

    /// <summary>Checks SOCKS4 username handling and local versus remote DNS for SOCKS4 and SOCKS4a.</summary>
    [TestMethod]
    [DataRow("socks4", "proxy.example", null, null, null)]
    [DataRow("socks4a", "proxy.example", null, null, null)]
    [DataRow("socks4", "proxy.example", 4433, null, null)]
    [DataRow("socks4", "proxy.example", null, "user", "")]
    [DataRow("socks4a", "proxy.example", 4433, "user", "")]
    [DataRow("socks4", "127.0.0.1", null, null, null)]
    [DataRow("socks4", "::1", null, null, null)]
    [DataRow("socks4", "[::1]", null, null, null)]
    public void Socks4Routes(string scheme, string host, int? port, string? user, string? password) =>
        Check(scheme, host, port, user, password, Mode.Socks4, 1080, scheme == "socks4");

    /// <summary>Checks each SOCKS5 scheme, its credentials and target resolution policy.</summary>
    [TestMethod]
    [DataRow("socks", "proxy.example", null, null, null)]
    [DataRow("socks5", "proxy.example", null, null, null)]
    [DataRow("socks5h", "proxy.example", null, null, null)]
    [DataRow("socks", "proxy.example", 4433, null, null)]
    [DataRow("socks", "proxy.example", null, "user", "pass")]
    [DataRow("socks5h", "proxy.example", 4433, "user", "pass")]
    [DataRow("socks", "127.0.0.1", null, null, null)]
    [DataRow("socks", "::1", null, null, null)]
    [DataRow("socks", "[::1]", null, null, null)]
    public void Socks5Routes(string scheme, string host, int? port, string? user, string? password) =>
        Check(scheme, host, port, user, password, Mode.Socks5, 1080, scheme != "socks5h");

    /// <summary>Rejects missing hosts, an unknown scheme and credentials forbidden by the selected proxy.</summary>
    [TestMethod]
    [DataRow("", "Invalid Signal proxy authority.")]
    [DataRow("socks:///", "Invalid Signal proxy authority.")]
    [DataRow("garbage://proxy.example", "Unsupported Signal proxy configuration.")]
    [DataRow("socks4://user:pass@proxy.example", "SOCKS4 does not support a proxy password.")]
    [DataRow("org.signal.tls://user@proxy.example", "The Signal TLS proxy scheme does not accept credentials.")]
    public void InvalidProxyParts(string value, string expectedError)
    {
        var address = new Uri(value, UriKind.RelativeOrAbsolute);
        var error = Assert.ThrowsExactly<ArgumentException>(() => SignalSockets.ParseProxyAddress(address));
        Assert.AreEqual(expectedError, error.Message);
    }

    private static void Check(string scheme, string host, int? port, string? user, string? password, Mode mode, int defaultPort, bool localTarget)
    {
        var address = new UriBuilder(scheme, host, port ?? -1)
        {
            UserName = user ?? "",
            Password = password ?? "",
        }.Uri;
        var route = SignalSockets.ParseProxyAddress(address);
        Assert.AreEqual(host.Trim('[', ']'), route.Host);
        Assert.AreEqual(port ?? defaultPort, route.Port);
        Assert.AreEqual(mode, route.Mode);
        Assert.AreEqual(localTarget, route.ResolveTargetLocally);
        Assert.AreEqual(user, route.Credentials?.UserName);
        Assert.AreEqual(password, route.Credentials?.Password);
    }
}
