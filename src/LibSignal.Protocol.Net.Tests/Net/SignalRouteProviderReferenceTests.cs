// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/route.rs, rust/net/infra/src/route/http.rs and rust/net/src/env.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Routes = LibSignal.Net.SignalCensorshipRoutes;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks the pinned route nesting and the settings applied at the managed transport boundary.</summary>
[TestClass]
public sealed class SignalRouteProviderReferenceTests
{
    /// <summary>Preserves separate DNS, TLS and HTTP identities in all three original WebSocket routes.</summary>
    [TestMethod]
    public async Task OriginalWebSocketRoutes()
    {
        var uri = new Uri("wss://http-host/ws-path");
        using var root = new LocalSignalWebSocket();
        using var frontRoot = new LocalSignalWebSocket();
        SignalTlsPolicy directTrust = root.Trust;
        var frontTrust = new SignalTlsPolicy([frontRoot.Certificate.RawData], SslProtocols.None);
        var direct = new Routes.Route(Direct: new("target-host", "sni-name", 8765, directTrust, false, "http-host"));
        var routes = Routes.WithDomainFronts(direct,
        [
            new("front-host", "/front-host-path-prefix", frontTrust, ["front-sni1", "front-sni2"],
                UseAllDomains: true, Http2: true, Name: "front-host"),
        ], SignalDomainFronting.OneDomainPerProxy, () => 0);

        Assert.HasCount(3, routes);
        Assert.AreSame(direct, routes[0]);
        AssertSelection(direct, uri, "target-host", "sni-name", "http-host", 8765, false, directTrust);
        Assert.AreEqual(SslProtocols.Tls13, direct.Trust(SignalTlsPolicy.SystemTrust).CreateOptions().EnabledSslProtocols);
        AssertSelection(routes[1], uri, "front-sni1", "front-sni1", "front-host", 443, true, frontTrust);
        AssertSelection(routes[2], uri, "front-sni2", "front-sni2", "front-host", 443, true, frontTrust);
        Assert.AreEqual(SslProtocols.None, routes[1].Trust(SignalTlsPolicy.SystemTrust).CreateOptions().EnabledSslProtocols);
        Assert.AreEqual("/front-host-path-prefix/ws-path", routes[1].DomainFront!.Address("wss", uri.AbsolutePath).AbsolutePath);
        Assert.AreEqual("/front-host-path-prefix/ws-path", routes[2].DomainFront!.Address("wss", uri.AbsolutePath).AbsolutePath);
        Assert.AreEqual("front-host", routes[1].DomainFront!.Name);
        Assert.AreEqual("front-host", routes[2].DomainFront!.Name);
        Assert.AreNotSame(direct.Trust(SignalTlsPolicy.SystemTrust), routes[1].Trust(SignalTlsPolicy.SystemTrust));

        var local = direct with { Direct = direct.Direct! with { TlsName = "localhost", Port = root.Uri.Port } };
        var options = new SignalNetworkOptions
        {
            Resolver = new(false, false, TimeProvider.System, (name, _) =>
            {
                Assert.AreEqual("target-host", name);
                return Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
            }),
        };
        Task server = root.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /ws-path HTTP/1.1\r\n");
            StringAssert.Contains(request, "Host: http-host\r\n");
            using WebSocket peer = await LocalSignalWebSocket.UpgradeAsync(ssl, request, "", token);
            await peer.SendAsync(new byte[] { 42 }.AsMemory(), WebSocketMessageType.Binary, true, token);
        });
        await using var connected = await SignalWebSocket.ConnectAsync(uri, new SignalSockets(options, []), options,
            new Dictionary<string, string>(), root.Token, useHttp2: true, configuredRoutes: [local]);
        Assert.IsTrue(connected.IsDirect);
        Assert.AreEqual(new SignalConnectionInfo("direct", SignalDnsSource.SystemLookup, "127.0.0.1"), connected.ConnectionInfo);
        CollectionAssert.AreEqual(new byte[] { 42 }, (await connected.ReceiveAsync(root.Token)).Payload.ToArray());
        await server;
    }

    /// <summary>Orders HTTP/2 direct, both first-provider fronts and one second-provider front.</summary>
    [TestMethod]
    public void OriginalHttpProviderOrder()
    {
        var uri = new Uri("https://direct-host");
        SignalTlsPolicy directTrust = LegacyRouteTrust();
        var frontTrust = new SignalTlsPolicy([], SslProtocols.None);
        var direct = new Routes.Route(Direct: new("direct-tcp-host", "direct-host", 1234, directTrust, true, "direct-host"));
        var routes = Routes.WithDomainFronts(direct,
        [
            new("front-host-1", "/prefix-1", frontTrust, ["front-sni-1a", "front-sni-1b"], UseAllDomains: true, Name: "front-1"),
            new("front-host-2", "/prefix-2", frontTrust, ["front-sni-2a", "front-sni-2b"], Name: "front-2"),
        ], SignalDomainFronting.OneDomainPerProxy, () => 0);
        Assert.HasCount(4, routes);
        AssertSelection(routes[0], uri, "direct-tcp-host", "direct-host", "direct-host", 1234, true, directTrust);
        AssertSelection(routes[1], uri, "front-sni-1a", "front-sni-1a", "front-host-1", 443, false, frontTrust);
        AssertSelection(routes[2], uri, "front-sni-1b", "front-sni-1b", "front-host-1", 443, false, frontTrust);
        AssertSelection(routes[3], uri, "front-sni-2a", "front-sni-2a", "front-host-2", 443, false, frontTrust);
        CollectionAssert.AreEqual(new string?[] { null, "/prefix-1", "/prefix-1", "/prefix-2" },
            routes.Select(route => route.DomainFront?.PathPrefix).ToArray());
        CollectionAssert.AreEqual(new string?[] { null, "front-1", "front-1", "front-2" },
            routes.Select(route => route.DomainFront?.Name).ToArray());
    }

    /// <summary>Checks every combination of fronting and Nagle settings with the original route fixtures.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task OriginalRouteProviderSettings(bool fronting, bool noDelay)
    {
        var service = new Uri("https://host:123");
        SignalTlsPolicy trust = SignalTlsPolicy.SystemTrust;
        var options = new SignalNetworkOptions
        {
            DomainFronting = fronting ? SignalDomainFronting.OneDomainPerProxy : SignalDomainFronting.Disabled,
            DisableNagleAlgorithm = noDelay, Tls = trust,
        };
        var template = new Routes.Route(Direct: new("host", "host", 123, trust, false, "host"));
        var routes = Routes.WithDomainFronts(template,
        [
            new("proxy-host-1", "/proxy-prefix", trust, ["sni-1-a", "sni-1-b"]),
            new("proxy-host0", "/proxy-prefix", trust, ["sni-2-a", "sni-2-b"]),
        ], options.DomainFronting, () => 0);
        Assert.HasCount(fronting ? 3 : 1, routes);
        Assert.AreSame(template, routes[0]);
        AssertSelection(template, service, "host", "host", "host", 123, false, trust);
        Assert.AreEqual(SslProtocols.Tls12 | SslProtocols.Tls13, template.Trust(trust).CreateOptions().EnabledSslProtocols);
        if (fronting)
        {
            AssertSelection(routes[1], service, "sni-1-a", "sni-1-a", "proxy-host-1", 443, false, trust);
            AssertSelection(routes[2], service, "sni-2-a", "sni-2-a", "proxy-host0", 443, false, trust);
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var sockets = new SignalSockets(options, [], fixedAddress: IPAddress.Loopback);
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        foreach (Routes.Route route in routes)
        {
            var connect = sockets.CreateTransportConnector(route, service, null);
            await using var stream = (NetworkStream)await connect(new DnsEndPoint(route.Host(service), port), stop.Token);
            using TcpClient peer = await listener.AcceptTcpClientAsync(stop.Token);
            Assert.AreEqual(noDelay, stream.Socket.NoDelay);
        }
    }

    /// <summary>Preserves the global order of all destinations for each explicit proxy mode.</summary>
    [TestMethod]
    public async Task OriginalProxyRouteOrder()
    {
        var service = new Uri("wss://http-host/ws-path");
        using var proxyRoot = new LocalSignalWebSocket();
        SignalTlsPolicy trust = LegacyRouteTrust();
        var proxyTrust = new SignalTlsPolicy([proxyRoot.Certificate.RawData], SslProtocols.None);
        var direct1 = new Routes.Route(Direct: new("direct-target-1", "direct-sni-1", 7898, trust, false));
        var direct2 = new Routes.Route(Direct: new("direct-target-2", "direct-sni-2", 7899, trust, false));
        var lookups = new List<string>();
        var resolver = new SignalDns(false, false, TimeProvider.System, (host, _) =>
        {
            lookups.Add(host);
            return Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
        });
        var tls = new SignalNetworkOptions
        {
            Proxy = new Uri("org.signal.tls://tls-proxy:13"),
            ProxyRouteOrder = SignalProxyRouteOrder.DirectThenProxy, Tls = trust, ProxyTls = proxyTrust, Resolver = resolver,
        };
        var routes = Routes.WithExplicitProxy([direct1, direct2], tls);
        CollectionAssert.AreEqual(new[] { direct1 with { BypassExplicitProxy = true }, direct2 with { BypassExplicitProxy = true },
            direct1, direct2 }, routes.ToArray());
        Assert.AreSame(trust, routes[2].Trust(proxyTrust));
        Assert.AreSame(proxyTrust, tls.ProxyTls);
        Assert.AreEqual(new SignalSockets.ProxyRoute("tls-proxy", 13, SignalSockets.ProxyMode.SignalTls, false, null),
            SignalSockets.ParseProxyAddress(tls.Proxy));
        var sockets = new SignalSockets(tls, []);
        foreach (Routes.Route route in routes)
        {
            SignalSockets.Peer[] peers = await sockets.ResolvePeersAsync(service, route, default);
            Assert.HasCount(1, peers);
            var key = sockets.RouteKey(service, route, peers[0]);
            Assert.AreEqual(route.BypassExplicitProxy ? null : "org.signal.tls", key.Proxy);
            Assert.AreEqual(route.Direct!.TlsName, key.TlsName);
            Assert.AreEqual(route.Direct.Port, key.Port);
        }
        CollectionAssert.AreEqual(new[] { "direct-target-1", "direct-target-2", "tls-proxy", "tls-proxy" }, lookups);

        var direct = new Routes.Route(Direct: new("direct-target", "direct-sni", 7898, trust, false));
        var proxyOnly = new SignalNetworkOptions { Proxy = tls.Proxy, ProxyTls = proxyTrust };
        CollectionAssert.AreEqual(new[] { direct }, Routes.WithExplicitProxy([direct], proxyOnly).ToArray());
        lookups.Clear();
        var socks = new SignalNetworkOptions
        {
            Proxy = new Uri("socks5h://socks-proxy:13"), ProxyRouteOrder = SignalProxyRouteOrder.ProxyThenDirect, Resolver = resolver,
        };
        var socksRoutes = Routes.WithExplicitProxy([direct], socks);
        CollectionAssert.AreEqual(new[] { direct, direct with { BypassExplicitProxy = true } },
            socksRoutes.ToArray());
        Assert.AreEqual(new SignalSockets.ProxyRoute("socks-proxy", 13, SignalSockets.ProxyMode.Socks5, false, null),
            SignalSockets.ParseProxyAddress(socks.Proxy));
        var socksSockets = new SignalSockets(socks, []);
        foreach (Routes.Route route in socksRoutes)
        {
            SignalSockets.Peer[] peers = await socksSockets.ResolvePeersAsync(service, route, default);
            Assert.HasCount(1, peers);
            Assert.IsNull(peers[0].ProxyTarget);
            Assert.AreEqual("direct-target", route.Host(service));
            Assert.AreEqual("direct-sni", route.TlsName(service));
            Assert.AreEqual(7898, route.Port(service));
        }
        CollectionAssert.AreEqual(new[] { "socks-proxy", "direct-target" }, lookups);
    }

    /// <summary>Expands all targets through Fastly before expanding the same targets through Google.</summary>
    [TestMethod]
    public void OriginalReflectorProviderOrder()
    {
        var service = new Uri("wss://grpc.chat.signal.org");
        SignalTlsPolicy trust = SignalTlsPolicy.SignalRoots();
        var routes1 = new Routes.Route(Direct: new("chat.signal.org", "direct-sni-1", 8443, trust, false));
        var routes2 = new Routes.Route(Direct: new("grpc.chat.signal.org", "direct-sni-2", 8443, trust, false));
        string[] fastlyNames = ["github.githubassets.com", "pinterest.com", "www.redditstatic.com"];
        string[] googleNames = ["www.google.com", "android.clients.google.com", "clients3.google.com", "clients4.google.com", "googlemail.com"];
        var options = new SignalNetworkOptions { EnableCensorshipCircumvention = true };
        for (int i = 0; i < 15; i++)
        {
            var configured = Routes.ForService(service, options, () => i);
            var fastly = new Routes.Front(fastlyNames[i % 3], "reflector-signal.global.ssl.fastly.net", "/tls-tunnel",
                SignalTlsPolicy.SystemTrust, Name: "proxyf");
            var google = new Routes.Front(googleNames[i % 5], "reflector-nrgwuv7kwq-uc.a.run.app", "/tls-tunnel",
                SignalTlsPolicy.GoogleReflectorRoots, Name: "proxyg");
            Assert.AreEqual(fastly, configured[1].Reflector);
            Assert.AreEqual(google, configured[2].Reflector);
            var routes = Routes.WithReflectors([routes1, routes2], [fastly, google]);
            CollectionAssert.AreEqual(new[] { routes1, routes2, routes1 with { Reflector = fastly },
                routes2 with { Reflector = fastly }, routes1 with { Reflector = google }, routes2 with { Reflector = google } },
                routes.ToArray());
            for (int j = 0; j < routes.Count; j++)
            {
                Assert.AreEqual(j % 2 == 0 ? "chat.signal.org" : "grpc.chat.signal.org", routes[j].Host(service));
                Assert.AreEqual(8443, routes[j].Port(service));
                if (routes[j].Reflector is { } reflector)
                {
                    Assert.AreEqual(443, reflector.Port);
                    Assert.IsFalse(reflector.Http2);
                    var headers = SignalReflectorStream.UpgradeHeaders(reflector, routes[j].Host(service), routes[j].Port(service),
                        "test-user-agent");
                    Assert.AreEqual(reflector.HttpHost, headers["Host"]);
                    Assert.AreEqual(j % 2 == 0 ? "chat.signal.org:8443" : "grpc.chat.signal.org:8443", headers["x-signal-host"]);
                    Assert.AreEqual("test-user-agent", headers["User-Agent"]);
                }
            }
        }
    }

    /// <summary>Formats the original domain and IPv4 route descriptions without including their literal addresses.</summary>
    [TestMethod]
    [DataRow("test.signal.org", "Unknown")]
    [DataRow("192.0.2.4", "V4")]
    [DataRow("2001:db8::4", "V6")]
    public void OriginalConnectionInfoDescription(string address, string family)
    {
        var connection = new SignalConnectionInfo("test", SignalDnsSource.SystemLookup, address);
        Assert.AreEqual($"route=test;dns_source=systemlookup;ip_type={family}", connection.ToString());
    }

    /// <summary>Keeps both the original fast and slow connections alive across their logging threshold.</summary>
    [TestMethod]
    [DataRow(50)]
    [DataRow(150)]
    public async Task OriginalConnectionLoggingThreshold(int delayMilliseconds)
    {
        var clock = new FakeTimeProvider();
        long started = clock.GetTimestamp();
        var pending = RouteConnector.ObserveConnectAsync(Connection(), TimeSpan.FromMilliseconds(100), clock, "test").AsTask();
        if (delayMilliseconds > 100)
        {
            clock.Advance(TimeSpan.FromMilliseconds(100));
            Assert.IsFalse(pending.IsCompleted);
            clock.Advance(TimeSpan.FromMilliseconds(50));
        }
        else
            clock.Advance(TimeSpan.FromMilliseconds(delayMilliseconds));
        Assert.AreEqual("success", await pending.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.AreEqual(TimeSpan.FromMilliseconds(delayMilliseconds), clock.GetElapsedTime(started));

        async ValueTask<string> Connection()
        {
            await Task.Delay(TimeSpan.FromMilliseconds(delayMilliseconds), clock);
            return "success";
        }
    }

    private static void AssertSelection(Routes.Route route, Uri service, string dnsName, string tlsName, string httpHost,
        int port, bool http2, SignalTlsPolicy trust)
    {
        Assert.AreEqual(dnsName, route.Host(service));
        Assert.AreEqual(tlsName, route.TlsName(service));
        Assert.AreEqual(httpHost, route.HttpHost);
        Assert.AreEqual(port, route.Port(service));
        Assert.AreEqual(http2, route.UseHttp2(!http2));
        Assert.AreSame(trust, route.Trust(SignalTlsPolicy.SystemTrust));
    }

    private static SignalTlsPolicy LegacyRouteTrust() =>
#pragma warning disable SYSLIB0039 // The upstream route fixture carries a TLS 1.1 floor without opening a connection.
        new([], SslProtocols.Tls11 | SslProtocols.Tls12 | SslProtocols.Tls13);
#pragma warning restore SYSLIB0039
}
