// SPDX-License-Identifier: AGPL-3.0-only
// Exercises rust/bridge/shared/src/net/svr2.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Net;
using LibSignal.Net.Proto.Svr2;
using LibSignal.Protocol.Net.Tests.Net;
using LibSignal.Service.Svr;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Kind = LibSignal.Net.Proto.Svr2.Request.InnerOneofCase;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the account SVR2 workflow during production enclave rotation.</summary>
[TestClass]
public sealed class Svr2RotationTests
{
    private static readonly EnclaveAuth Auth = new("svr", "token");
    private static readonly SvrKey Key = new(Convert.FromHexString(
        "1717171717171717171717171717171717171717171717171717171717171717"));

    // PIN keys from the native v0.110.0 PinHash.fromUsernameMrenclave and ciphertexts from its HMAC-SHA256-SIV layout.
    private static readonly ByteString CurrentPin = Hex("c95bc857c5138e2f20e05aa12af5312e00958f093ea06f3142691b4e169b433a");
    private static readonly ByteString PreviousPin = Hex("0c940d7347f4302ad3e2a3b8080e486900d684fe419320624de058fc99c373ac");
    private static readonly ByteString CurrentData = Hex(
        "785866da2601ba6c6aef66d8f3be268659b6832a5ddc3973ccc3c377b0aa9469e7564120303559aa0bbe636b758c7c1a");
    private static readonly ByteString PreviousData = Hex(
        "be8ae1c9734f13dfc7cf6fa6b22ded9c7e412d190f61919c8cc6b3ee823ac3ce60e2ae99f937e4a56dc6927a85936c08");

    /// <summary>Tries previous after missing data or HTTP 404 and preserves a PIN mismatch.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(404)]
    [DataRow(1)]
    public async Task RestoreFallsBackOnlyWhenMissing(int currentOutcome)
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        using var unavailable = currentOutcome == 404 ? new LocalSignalWebSocket() : null;
        Task? rejectedUpgrade = unavailable?.RunAsync(async (ssl, request, token) =>
        {
            StringAssert.StartsWith(request, "GET /v1/fdbbacdc0c043d0d53fe1440f62728de0386f45ab0a275bd8f99e03a02af355e HTTP/1.1");
            await ssl.WriteAsync("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(), token);
        });
        var calls = new List<bool>();
        var service = new SecureValueRecoveryV2(chat, SignalEnvironment.Production, async (auth, previous, token) =>
        {
            calls.Add(previous);
            if (!previous && unavailable is not null)
            {
                var endpoint = new Uri(unavailable.Uri, EnclaveEndpoint.SgxPath(
                    Convert.FromHexString(SignalEnvironment.Production.Svr2Measurement)));
                return new Svr2Client(await SignalNetwork.ConnectEnclaveAsync(endpoint, [], auth,
                    new SignalNetworkOptions { Tls = unavailable.Trust },
                    _ => throw new AssertFailedException("An HTTP 404 must precede attestation."), token));
            }
            return new Protocol(request =>
            {
                Assert.AreEqual(Kind.Restore, request.InnerCase);
                Assert.AreEqual(previous ? PreviousPin : CurrentPin, request.Restore.Pin);
                return new Response
                {
                    Restore = previous ? new RestoreResponse
                    {
                        Status = RestoreResponse.Types.Status.Ok, Tries = 7, Data = PreviousData,
                    } : new RestoreResponse
                    {
                        Status = currentOutcome == 0 ? RestoreResponse.Types.Status.Missing :
                            RestoreResponse.Types.Status.PinMismatch, Tries = 3,
                    },
                };
            });
        });

        if (currentOutcome == 1)
        {
            var error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() => service.RestoreAsync("1234", Auth, remote.Token));
            Assert.AreEqual(Svr2Error.PinMismatch, error.Error);
            Assert.AreEqual(3u, error.TriesRemaining);
            CollectionAssert.AreEqual(new[] { false }, calls);
        }
        else
        {
            var result = await service.RestoreAsync("1234", Auth, remote.Token);
            CollectionAssert.AreEqual(Key.Serialize(), result.Key.Serialize());
            Assert.AreEqual(7u, result.TriesRemaining);
            CollectionAssert.AreEqual(new[] { false, true }, calls);
        }
        if (rejectedUpgrade is not null)
            await rejectedUpgrade;
    }

    /// <summary>Commits the previous write before current upload and skips only a decommissioned previous endpoint.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(404)]
    [DataRow(1)]
    public async Task BackupWritesPreviousFirst(int previousOutcome)
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        Task server = AuthorizeAsync(remote);
        var calls = new List<(bool Previous, Kind Operation)>();
        var service = new SecureValueRecoveryV2(chat, SignalEnvironment.Production, (_, previous, _) =>
        {
            if (previous && previousOutcome == 404)
                throw NotFound();
            return Task.FromResult<ISvr2Protocol>(new Protocol(request =>
            {
                calls.Add((previous, request.InnerCase));
                ByteString data = previous ? PreviousData : CurrentData;
                if (request.InnerCase == Kind.Backup)
                {
                    Assert.AreEqual(previous ? PreviousPin : CurrentPin, request.Backup.Pin);
                    Assert.AreEqual(data, request.Backup.Data);
                    Assert.AreEqual(6u, request.Backup.MaxTries);
                    return new Response { Backup = new BackupResponse { Status = BackupResponse.Types.Status.Ok } };
                }
                Assert.AreEqual(Kind.Expose, request.InnerCase);
                Assert.AreEqual(data, request.Expose.Data);
                return new Response { Expose = new ExposeResponse { Status = previous && previousOutcome == 1
                    ? ExposeResponse.Types.Status.Error : ExposeResponse.Types.Status.Ok } };
            }));
        });

        if (previousOutcome == 1)
        {
            var error = await Assert.ThrowsExactlyAsync<Svr2Exception>(() =>
                service.SetPinAsync("1234", Key, 6, remote.Token));
            Assert.AreEqual(Svr2Error.Protocol, error.Error);
            CollectionAssert.AreEqual(new[] { (true, Kind.Backup), (true, Kind.Expose) }, calls);
        }
        else
        {
            Assert.IsTrue((await service.SetPinAsync("1234", Key, 6, remote.Token)).IsComplete);
            CollectionAssert.AreEqual(previousOutcome == 404
                ? new[] { (false, Kind.Backup), (false, Kind.Expose) }
                : new[] { (true, Kind.Backup), (true, Kind.Expose), (false, Kind.Backup), (false, Kind.Expose) }, calls);
        }
        await server;
    }

    /// <summary>Attempts both deletions, reports failures, and accepts a previous enclave's 404.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task DeleteAttemptsBothEnclaves(bool failedPrevious, bool decommissioned)
    {
        using var remote = new LocalSignalWebSocket();
        await using var chat = ServiceTransportTests.OpenChat(remote, true);
        Task server = AuthorizeAsync(remote);
        var calls = new ConcurrentBag<bool>();
        var failure = new IOException("Delete failed.");
        var service = new SecureValueRecoveryV2(chat, SignalEnvironment.Production, (_, previous, _) =>
        {
            if (previous && decommissioned)
            {
                calls.Add(previous);
                throw NotFound();
            }
            return Task.FromResult<ISvr2Protocol>(new Protocol(request =>
            {
                Assert.AreEqual(Kind.Delete, request.InnerCase);
                calls.Add(previous);
                if (previous == failedPrevious)
                    throw failure;
                return new Response { Delete = new DeleteResponse() };
            }));
        });

        if (decommissioned)
            await service.DeleteAsync(remote.Token);
        else
            Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<IOException>(() => service.DeleteAsync(remote.Token)));
        CollectionAssert.AreEquivalent(new[] { false, true }, calls.ToArray());
        await server;
    }

    private static ByteString Hex(string value) => ByteString.CopyFrom(Convert.FromHexString(value));

    private static SignalUpgradeException NotFound() => new(HttpStatusCode.NotFound, null, new IOException(),
        requireConfirmation: false);

    private static Task AuthorizeAsync(LocalSignalWebSocket remote) => remote.RunAsync(async (ssl, upgrade, token) =>
    {
        using var peer = await LocalSignalWebSocket.UpgradeAsync(ssl, upgrade, "", token);
        var message = await ServiceTransportTests.ReadRequestAsync(peer, token);
        Assert.AreEqual("/v2/svr/auth", message.Path);
        await ServiceTransportTests.ReplyAsync(peer, message, 200, """{"username":"svr","password":"token"}""", token);
    });

    private sealed class Protocol(Func<Request, Response> reply) : ISvr2Protocol
    {
        public Task<Response> ExchangeAsync(Request request, CancellationToken cancellationToken = default) =>
            Task.FromResult(reply(request));
    }
}
