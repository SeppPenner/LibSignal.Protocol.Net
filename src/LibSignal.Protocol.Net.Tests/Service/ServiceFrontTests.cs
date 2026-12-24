// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the port of app/src/main/java/org/thoughtcrime/securesms/push/SignalServiceNetworkAccess.kt
// and app/src/main/res/raw/censorship_fronting.store and censorship_digicert.store (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Text;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks the Android service fronts and their HTTPS request routing.</summary>
[TestClass]
public sealed class ServiceFrontTests
{
    /// <summary>Checks each Android country profile and the combined fallback.</summary>
    [TestMethod]
    [DataRow(20, "www.google.com.eg", 6)]
    [DataRow(971, "www.google.ae", 6)]
    [DataRow(968, "www.google.com.om", 6)]
    [DataRow(974, "www.google.com.qa", 6)]
    [DataRow(998, "www.google.co.uz", 6)]
    [DataRow(58, "www.google.co.ve", 6)]
    [DataRow(92, "www.google.com.pk", 6)]
    [DataRow(98, "github.githubassets.com", 3)]
    [DataRow(53, "github.githubassets.com", 3)]
    [DataRow(1, "www.google.com", 8)]
    [DataRow(null, "www.google.com", 8)]
    public void CountryCatalog(int? callingCode, string first, int count)
    {
        var endpoints = ServiceEndpoints.ForCensorshipCircumvention(callingCode);
        Assert.AreEqual(count != 8, ServiceEndpoints.IsCensoredByDefault(callingCode ?? 1));
        foreach (SignalServiceEndpoint endpoint in endpoints.Cdns.Values.Append(endpoints.Storage).Append(endpoints.Service))
        {
            var routes = endpoint.Routes!;
            Assert.HasCount(count, routes);
            Assert.AreEqual(first, routes[0].DomainFront!.TlsName);
            if (count != 3)
                CollectionAssert.AreEqual(new[]
                {
                    "www.google.com", "android.clients.google.com", "clients3.google.com", "clients4.google.com", "googlemail.com"
                }, routes.Skip(count == 6 ? 1 : 0).Take(5).Select(route => route.DomainFront!.TlsName).ToArray());
            if (count != 6)
                CollectionAssert.AreEqual(new[] { "github.githubassets.com", "pinterest.com", "www.redditstatic.com" },
                    routes.TakeLast(3).Select(route => route.DomainFront!.TlsName).ToArray());
        }
    }

    /// <summary>Checks the request path and authority for every service, storage and CDN front group.</summary>
    [TestMethod]
    [DataRow(-2, "/service", "chat-signal.global.ssl.fastly.net")]
    [DataRow(-1, "/storage", "storage.signal.org.global.prod.fastly.net")]
    [DataRow(0, "/cdn", "cdn.signal.org.global.prod.fastly.net")]
    [DataRow(2, "/cdn2", "cdn2.signal.org.global.prod.fastly.net")]
    [DataRow(3, "/cdn3", "cdn3-signal.global.ssl.fastly.net")]
    public async Task FrontedHttps(int cdnNumber, string googlePath, string fastlyHost)
    {
        var endpoints = ServiceEndpoints.ForCensorshipCircumvention();
        SignalServiceEndpoint endpoint = cdnNumber switch
        {
            -2 => endpoints.Service,
            -1 => endpoints.Storage,
            _ => endpoints.Cdns[(uint)cdnNumber]
        };
        var google = endpoint.Routes![0].DomainFront!;
        var fastly = endpoint.Routes[5].DomainFront!;
        Assert.AreEqual("reflector-nrgwuv7kwq-uc.a.run.app", google.HttpHost);
        Assert.AreEqual(googlePath, google.PathPrefix);
        Assert.AreEqual(fastlyHost, fastly.HttpHost);
        Assert.AreEqual("", fastly.PathPrefix);
        var googleTls = google.Trust.CreateOptions();
        var fastlyTls = fastly.Trust.CreateOptions();
        Assert.AreEqual(SslProtocols.Tls12, googleTls.EnabledSslProtocols);
        Assert.HasCount(7, googleTls.CertificateChainPolicy!.CustomTrustStore);
        Assert.AreEqual(SslProtocols.Tls12 | SslProtocols.Tls13, fastlyTls.EnabledSslProtocols);
        Assert.HasCount(108, fastlyTls.CertificateChainPolicy!.CustomTrustStore);

        foreach (var front in new[] { google, fastly })
        {
            using var fake = new LocalSignalWebSocket();
            Task server = fake.RunAsync(async (ssl, request, token) =>
            {
                StringAssert.StartsWith(request, $"GET {front.PathPrefix}/object%2Fname?token=a%2Bb HTTP/1.1\r\n");
                StringAssert.Contains(request, $"Host: {front.HttpHost}\r\n");
                await ssl.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"), token);
            });
            var localFront = front with { TlsName = "localhost", Port = fake.Uri.Port, Trust = fake.Trust };
            var localEndpoint = new SignalServiceEndpoint(endpoint, [new SignalCensorshipRoutes.Route(localFront)]);
            var network = new SignalNetwork(SignalEnvironment.Production, ServiceTransportTests.NetworkOptions(fake));
            using HttpClient client = network.CreateHttpClient(localEndpoint);
            using HttpResponseMessage response = await client.GetAsync("/object%2Fname?token=a%2Bb", fake.Token);
            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
            Assert.AreEqual("ok", await response.Content.ReadAsStringAsync(fake.Token));
            await server;
        }
    }
}
