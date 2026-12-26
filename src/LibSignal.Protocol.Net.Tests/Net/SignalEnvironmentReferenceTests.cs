// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/env.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using LibSignal.Attest;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks the pinned environment settings and their use by managed transports.</summary>
[TestClass]
public sealed class SignalEnvironmentReferenceTests
{
    /// <summary>Matches each current and previous environment endpoint against the attestation group's ID.</summary>
    [TestMethod]
    [DataRow(false, 9849236121871729655UL, 11311619198250676136UL)]
    [DataRow(true, 12510703925871071514UL, null)]
    public void OriginalSvr2GroupIds(bool staging, ulong current, ulong? previous)
    {
        SignalEnvironment environment = staging ? SignalEnvironment.Staging : SignalEnvironment.Production;
        Assert.AreEqual(current, Svr2Attestation.LookupGroupId(Convert.FromHexString(environment.Svr2Measurement)));
        Assert.AreEqual(previous, environment.PreviousSvr2Measurement is { } measurement
            ? Svr2Attestation.LookupGroupId(Convert.FromHexString(measurement)) : null);
    }

    /// <summary>Checks upgrade rejection confirmation on the direct and every fallback route in both environments.</summary>
    [TestMethod]
    [DataRow(false, true)]
    [DataRow(true, true)]
    [DataRow(false, false)]
    [DataRow(true, false)]
    public async Task OriginalWebSocketConfirmationPolicies(bool staging, bool chat)
    {
        SignalEnvironment environment = staging ? SignalEnvironment.Staging : SignalEnvironment.Production;
        SignalServiceEndpoint endpoint = chat ? environment.Chat : environment.Cdsi;
        Assert.AreEqual(chat, endpoint.RequiresWebSocketConfirmation);
        Assert.AreEqual("x-signal-timestamp", SignalServiceEndpoint.ChatConfirmationHeader);
        var routes = SignalCensorshipRoutes.ForService(endpoint.Address,
            new SignalNetworkOptions { DomainFronting = SignalDomainFronting.AllDomains }, () => 0);
        Assert.HasCount(9, routes);

        foreach (SignalCensorshipRoutes.Route route in routes)
        {
            await CheckLocalRejection(route, endpoint, chat, false);
            await CheckLocalRejection(route, endpoint, chat, true);
        }
    }

    private static async Task CheckLocalRejection(SignalCensorshipRoutes.Route route, SignalServiceEndpoint endpoint,
        bool chat, bool confirmed)
    {
        using var local = new LocalSignalWebSocket();
        var options = new SignalNetworkOptions { UseDnsOverHttps = false, UseIpv6 = false, Tls = local.Trust };
        var localRoute = route.DomainFront is { } front
            ? route with { DomainFront = front with { TlsName = "localhost", Port = local.Uri.Port, Trust = local.Trust } }
            : route;
        string path = chat ? "/v1/websocket/" : "/v1/measurement/discovery";
        Uri uri = new Uri(local.Uri, path);
        Task server = local.RunAsync(async (stream, request, token) =>
        {
            StringAssert.StartsWith(request, $"GET {route.DomainFront?.PathPrefix}{path} HTTP/1.1");
            if (route.DomainFront is { } domainFront)
                StringAssert.Contains(request, $"Host: {domainFront.HttpHost}\r\n");
            string header = confirmed ? "x-signal-timestamp: 1\r\n" : string.Empty;
            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                $"HTTP/1.1 403 Forbidden\r\n{header}Content-Length: 0\r\n\r\n"), token);
        });
        var rejection = await Assert.ThrowsExactlyAsync<SignalUpgradeException>(() => SignalWebSocket.ConnectAsync(uri,
            new SignalSockets(options, [IPAddress.Loopback]), options, new Dictionary<string, string>(), local.Token,
            configuredRoutes: [localRoute], requireConfirmation: endpoint.RequiresWebSocketConfirmation));
        Assert.AreEqual(HttpStatusCode.Forbidden, rejection.StatusCode);
        Assert.AreEqual(!chat || confirmed, rejection.IsServerRejection);
        await server;
    }
}
