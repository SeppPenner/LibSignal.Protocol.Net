// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/cds/CdsiV2Service.java
// and api/svr/SecureValueRecoveryV2.kt and SecureValueRecoveryV3.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service;
using LibSignal.Service.Cds;
using LibSignal.Service.Svr;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks HTTP authorization for the attested services.</summary>
[TestClass]
public sealed class EnclaveAuthorizationEndpointTests
{
    /// <summary>Enumerates the CDSI and SVR authorization methods.</summary>
    public static IEnumerable<object[]> Endpoints =>
        new[] { typeof(CdsiV2Service), typeof(SecureValueRecoveryV2), typeof(SecureValueRecoveryV3) }
        .SelectMany(type => type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
        .Where(method => method.Name == nameof(CdsiV2Service.GetAuthorizationAsync))
        .Select(method => new object[] { method.DeclaringType!.Name });

    /// <summary>Checks the account authorization, the GET path, credential decoding, and rejected requests.</summary>
    [TestMethod]
    [DynamicData(nameof(Endpoints))]
    public async Task Endpoint(string endpoint)
    {
        using var fake = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(fake, true);
        var token = fake.Token;
        Func<Task<EnclaveAuth>> fetch;
        string path;
        switch (endpoint)
        {
            case nameof(CdsiV2Service):
                path = "/v2/directory/auth";
                fetch = () => CdsiV2Service.GetAuthorizationAsync(chat, token);
                break;
            case nameof(SecureValueRecoveryV2):
                path = "/v2/svr/auth";
                var svr2 = new SecureValueRecoveryV2(chat, 1, (_, _) =>
                    throw new AssertFailedException("Expected a credential request only."));
                fetch = () => svr2.GetAuthorizationAsync(token);
                break;
            case nameof(SecureValueRecoveryV3):
                path = "/v3/backup/auth";
                fetch = async () =>
                {
                    var authorization = await new SecureValueRecoveryV3(chat).GetAuthorizationAsync(token);
                    CollectionAssert.AreEqual(new byte[] { 1, 2 }, authorization.ShareSet!.Value.ToArray());
                    return authorization.Authorization;
                };
                break;
            default:
                throw new AssertFailedException($"Missing enclave authorization fixture for {endpoint}.");
        }

        Task server = fake.RunAsync(async (ssl, upgrade, serverToken) =>
        {
            StringAssert.Contains(upgrade, "Basic ZGV2aWNlOnNlY3JldA==");
            using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", serverToken);
            foreach (uint status in new uint[] { 200, 401, 429 })
            {
                var message = await ServiceTransportTests.ReadRequestAsync(peer, serverToken);
                Assert.AreEqual("GET", message.Verb);
                Assert.AreEqual(path, message.Path);
                Assert.IsFalse(message.HasBody);
                Assert.HasCount(0, message.Headers);
                await ServiceTransportTests.ReplyAsync(peer, message, status, status == 200
                    ? """{"username":"enclave","password":"token","shareSet":"AQI"}""" : null, serverToken, "Retry-After: 6");
            }
        });

        EnclaveAuth credentials = await fetch();
        Assert.AreEqual("enclave", credentials.Username);
        Assert.AreEqual("token", credentials.Password);
        foreach (int status in new[] { 401, 429 })
        {
            var rejected = await Assert.ThrowsExactlyAsync<ServiceStatusException>(async () => await fetch());
            Assert.AreEqual(status, rejected.StatusCode);
            Assert.AreEqual(6L, rejected.RetryAfterSeconds);
        }
        await server;
    }
}
