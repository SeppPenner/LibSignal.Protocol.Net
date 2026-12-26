// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/ws/usernames.rs and rust/net/chat/src/grpc/usernames.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Grpc.Account;
using LibSignal.Net.Grpc.Common;
using LibSignal.Net.Proto.Chat;
using LibSignal.Usernames;
using Microsoft.AspNetCore.Http;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Honors the username hash transport selection and returns null for either transport's missing result.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task UsernameHashTransportSelection(bool useWebSocket)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        byte[] hash = [0, 0xff, 0xff, 0xff, .. new byte[28]];
        using var reply = new Reply("/org.signal.chat.account.AccountsAnonymous/LookupUsernameHash",
            new LookupUsernameHashRequest { UsernameHash = ByteString.CopyFrom(hash) },
            new LookupUsernameHashResponse { NotFound = new() }, expectAuthorization: false);
        var webSocketRequest = new TaskCompletionSource<WebSocketRequestMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = await LoopbackGrpcService.StartAsync(async context =>
        {
            using WebSocket peer = await context.WebSockets.AcceptWebSocketAsync();
            using var untilClose = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, context.RequestAborted);
            if (useWebSocket)
            {
                var request = WebSocketMessage.Parser.ParseFrom(await LocalSignalWebSocket.ReceiveAsync(peer, untilClose.Token)).Request;
                var message = new WebSocketMessage
                {
                    Type = WebSocketMessage.Types.Type.Response,
                    Response = new WebSocketResponseMessage { Status = 404, Id = request.Id },
                };
                await peer.SendAsync(message.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, untilClose.Token);
                webSocketRequest.SetResult(request);
            }
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, untilClose.Token);
            }
            catch (OperationCanceledException) when (untilClose.IsCancellationRequested)
            {
            }
        }, reply);
        var settings = new Dictionary<string, string>();
        if (useWebSocket)
            settings.Add("grpc.AccountsAnonymousLookupUsernameHash", "ws");
        await using var client = await server.ConnectChatAsync(new ChatConnectionOptions { RemoteConfiguration = settings }, timeout.Token);
        Assert.IsNull(await client.LookupUsernameHashAsync(hash, timeout.Token));
        Assert.AreEqual(useWebSocket ? 0 : 1, reply.Calls);
        if (useWebSocket)
        {
            WebSocketRequestMessage request = await webSocketRequest.Task.WaitAsync(timeout.Token);
            Assert.AreEqual("GET", request.Verb);
            Assert.AreEqual("/v1/accounts/username_hash/AP___w" + new string('A', 37), request.Path);
        }
    }

    /// <summary>Checks every username hash service identifier and transport error reply.</summary>
    [TestMethod]
    [DataRow("aci", false)]
    [DataRow("pni", false)]
    [DataRow("type 50", false)]
    [DataRow("short UUID", false)]
    [DataRow("missing", false)]
    [DataRow("not found", false)]
    [DataRow("internal", false)]
    [DataRow("aci", true)]
    [DataRow("pni", true)]
    [DataRow("type 50", true)]
    [DataRow("short UUID", true)]
    [DataRow("missing", true)]
    [DataRow("not found", true)]
    [DataRow("internal", true)]
    public async Task OriginalUsernameHashReplies(string scenario, bool throughChat)
    {
        Guid aci = Guid.Parse("9d0652a3-dcc3-4d11-975f-74d61598733f");
        byte[] key = throughChat ? [0, 0xff, 0xff, 0xff, .. new byte[28]] : [0, 0xff, 0xff, 0xff];
        var response = new LookupUsernameHashResponse();
        if (scenario is "aci" or "pni" or "type 50" or "short UUID")
            response.ServiceIdentifier = new ServiceIdentifier
            {
                IdentityType = scenario == "pni" ? IdentityType.Pni : scenario == "type 50" ? (IdentityType)50 : IdentityType.Aci,
                Uuid = scenario == "short UUID" ? ByteString.CopyFrom([1, 2, 3]) : ByteString.CopyFrom(aci.ToByteArray(true)),
            };
        else if (scenario == "not found")
            response.NotFound = new();
        using var reply = new Reply("/org.signal.chat.account.AccountsAnonymous/LookupUsernameHash",
            new LookupUsernameHashRequest { UsernameHash = ByteString.CopyFrom(key) }, response,
            expectAuthorization: false, grpcStatus: scenario == "internal" ? 13 : 0);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        if (throughChat)
        {
            await using var server = await LoopbackGrpcService.StartAsync(HoldChatAsync, reply);
            await using var chat = await server.ConnectChatAsync(new ChatConnectionOptions(), stop.Token);
            await CheckLookupAsync(() => chat.LookupUsernameHashAsync(key, stop.Token));
            Assert.AreEqual(1, reply.Calls);
            await Assert.ThrowsExactlyAsync<ArgumentException>(() => chat.LookupUsernameHashAsync(key.AsMemory(0, 4), stop.Token));
        }
        else
        {
            using var grpc = reply.CreateClient(authenticated: true);
            await CheckLookupAsync(() => ChatConnection.LookupUsernameHashGrpcAsync(grpc, key, stop.Token));
        }
        Assert.AreEqual(1, reply.Calls);

        async Task CheckLookupAsync(Func<Task<Aci?>> lookup)
        {
            if (scenario is "aci" or "not found")
                Assert.AreEqual(scenario == "aci" ? new Aci(aci) : null, await lookup());
            else if (scenario == "internal")
            {
                var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(lookup);
                Assert.AreEqual(13, error.StatusCode);
                Assert.AreEqual(ChatFailureKind.Transport, error.Kind);
            }
            else
                await Assert.ThrowsExactlyAsync<InvalidDataException>(lookup);
        }
    }

    /// <summary>Replays the original username-link encrypted reply and its three other response cases.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("not found")]
    [DataRow("short")]
    [DataRow("missing")]
    public async Task OriginalUsernameLinkReplies(string scenario)
    {
        Guid handle = Guid.Parse("f63364ab-5d53-4300-93d8-3f38ff26af98");
        byte[] entropy = Convert.FromHexString("4302c613c092a51c5394becffeb6f697300a605348e93f03c3db95e0b03d28f1");
        const string encrypted = "kj5ah-VbEgjpfJsNt-Wto2H626DRmJSVpYPy0yPOXA8kiSFkBCD8ysFlJ-Z3MhiAnt_R3Nm7ZY0W5fiRDLVbhaE2z-KO2xdf5NcVbkewCzhvveecS3hHskDp1aSfbvwTZNNGPmAuKWvJ1MPdHzsF0w";
        var response = new LookupUsernameLinkResponse();
        if (scenario == "success")
            response.UsernameCiphertext = ByteString.CopyFrom(Convert.FromBase64String(encrypted.Replace('-', '+').Replace('_', '/') + "=="));
        else if (scenario == "not found")
            response.NotFound = new();
        else if (scenario == "short")
            response.UsernameCiphertext = ByteString.CopyFromUtf8("!garbage!");
        using var reply = new Reply("/org.signal.chat.account.AccountsAnonymous/LookupUsernameLink",
            new LookupUsernameLinkRequest { UsernameLinkHandle = ByteString.CopyFrom(handle.ToByteArray(true)) }, response,
            expectAuthorization: false);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await using var server = await LoopbackGrpcService.StartAsync(HoldChatAsync, reply);
        await using var chat = await server.ConnectChatAsync(new ChatConnectionOptions(), stop.Token);
        Task<Username?> Lookup() => chat.LookupUsernameLinkAsync(handle, entropy, stop.Token);
        if (scenario == "short")
            Assert.AreEqual("Truncated username link ciphertext.", (await Assert.ThrowsExactlyAsync<CryptographicException>(Lookup)).Message);
        else if (scenario == "missing")
            Assert.AreEqual("Missing username link response.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(Lookup)).Message);
        else
            Assert.AreEqual(scenario == "success" ? "moxie.01" : null, (await Lookup())?.ToString());
        Assert.AreEqual(1, reply.Calls);
    }

    /// <summary>Matches the stored proof derived from the upstream fixed seed.</summary>
    [TestMethod]
    public void OriginalSeededUsernameProof()
    {
        // First 32 bytes of the upstream ChaCha20Rng initialized with seed_from_u64(0).
        byte[] randomness = Convert.FromHexString("b2f7f581d6de3c06a822fd6e7e8265fbc00f8401696a5bdc34f5a6d2ff3f922f");
        byte[] expected = Convert.FromBase64String("gpplBfu0UNhHs9/BSYIf1/y9G4EEEg8D02nw79nt/gTcUj1isL6KJlydRYI9+CdDcMS2+jl7f2KqPvRyy6mxAktWpipDNJcwyhng+hdeEIfVfE4ziksMYhApMkQbo6kBi+fNCVSy6BA3SlCC1GVHtOdggnLy3u1ffojmupc3rgk=");
        CollectionAssert.AreEqual(expected, Username.Parse("moxie.01").GenerateProof(randomness));
    }

    /// <summary>Checks both link retention flags and the original missing-username response.</summary>
    [TestMethod]
    [DataRow(true, true)]
    [DataRow(false, true)]
    [DataRow(false, false)]
    public async Task OriginalUsernameSetLink(bool keepHandle, bool success)
    {
        Guid handle = Guid.Parse("c525f4f7-af58-47cc-936e-d1b717f3c50a");
        ByteString ciphertext = ByteString.CopyFromUtf8("fun encrypted username");
        var response = success ? new SetUsernameLinkResponse { UsernameLinkHandle = ByteString.CopyFrom(handle.ToByteArray(true)) }
            : new SetUsernameLinkResponse { NoUsernameSet = new() };
        using var reply = new Reply("/org.signal.chat.account.Accounts/SetUsernameLink",
            new SetUsernameLinkRequest { UsernameCiphertext = ciphertext, KeepLinkHandle = keepHandle }, response,
            expectAuthorization: true);
        using var client = reply.CreateClient(authenticated: true);
        Task<Guid> Set() => client.SetUsernameLinkAsync(ciphertext.Memory, keepHandle);
        if (success)
            Assert.AreEqual(handle, await Set());
        else
            Assert.AreEqual(UsernameMutationError.UsernameNotSet,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<UsernameMutationError>>(Set)).Error);
        Assert.AreEqual(1, reply.Calls);
    }

    /// <summary>Checks the authenticated empty requests for both username delete operations.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalUsernameDelete(bool linkOnly)
    {
        using var reply = linkOnly
            ? new Reply("/org.signal.chat.account.Accounts/DeleteUsernameLink", new DeleteUsernameLinkRequest(), new DeleteUsernameLinkResponse(),
                expectAuthorization: true)
            : new Reply("/org.signal.chat.account.Accounts/DeleteUsernameHash", new DeleteUsernameHashRequest(), new DeleteUsernameHashResponse(),
                expectAuthorization: true);
        using var client = reply.CreateClient(authenticated: true);
        await (linkOnly ? client.DeleteUsernameLinkAsync() : client.DeleteUsernameHashAsync());
        Assert.AreEqual(1, reply.Calls);
    }

    private static async Task HoldChatAsync(HttpContext context)
    {
        using var peer = await context.WebSockets.AcceptWebSocketAsync();
        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted);
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
        }
    }
}
