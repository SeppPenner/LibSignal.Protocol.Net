// SPDX-License-Identifier: AGPL-3.0-only

using System.Net.WebSockets;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Attest;
using LibSignal.Core;
using LibSignal.Net.Proto.Cdsi;
using LibSignal.Net.Proto.Svr2;
using Microsoft.AspNetCore.Http;
using SvrRequest = LibSignal.Net.Proto.Svr2.Request;
using Socket = System.Net.WebSockets.WebSocket;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    private readonly LocalEnclaveResponder enclave = new();
    private readonly Dictionary<Account, LocalSvr2Backup> backups = [];
    private readonly Dictionary<Account, HashSet<ByteString>> discoveryTokens = [];
    private int completedDiscoveries;

    /// <summary>The out-of-band public key used to authenticate the local enclave responder.</summary>
    public byte[] EnclavePublicKey => enclave.PublicKey;

    /// <summary>The local identifier that scopes PIN hashing for the SVR2 fake.</summary>
    public const ulong SvrGroupId = 1;

    /// <summary>Counts CDSI lookups whose tokens have been acknowledged.</summary>
    public int CompletedDiscoveries
    {
        get { lock (gate) return completedDiscoveries; }
    }

    /// <summary>Returns whether the account has an exposed backup in the SVR2 fake.</summary>
    public bool HasExposedBackup(ServiceId account)
    {
        lock (gate)
            return backups.GetValueOrDefault(accounts[account.ToString()])?.IsExposed == true;
    }

    private static Reply EnclaveAuthorization(Device? device, bool cdsi) => device is null ? new(401)
        : Json(new
        {
            username = device.Account.Aci.ToString(),
            password = cdsi ? device.Account.CdsiPassword : device.Account.SvrPassword
        });

    private async Task EnclaveAsync(HttpContext context)
    {
        bool cdsi = context.Request.Path == "/enclave/cdsi";
        var (username, password) = Basic(context.Request.Headers.Authorization.ToString());
        Account? account;
        lock (gate)
        {
            account = accounts.GetValueOrDefault(username);
            if (account is not null && password != (cdsi ? account.CdsiPassword : account.SvrPassword))
                account = null;
        }
        if (!context.WebSockets.IsWebSocketRequest || account is null)
        {
            context.Response.StatusCode = 401;
            return;
        }

        using var socket = await context.WebSockets.AcceptWebSocketAsync();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, app.Lifetime.ApplicationStopping);
        var token = lifetime.Token;
        try
        {
            // The test responder advertises its pinned key in place of SGX evidence.
            await SendPacketAsync(socket, EnclavePublicKey, token);
            byte[]? initial = await ReadPacketAsync(socket, token);
            if (initial is null)
                return;
            var (connection, response) = enclave.Accept(initial);
            using var channel = connection;
            await SendPacketAsync(socket, response, token);
            if (cdsi)
                await DiscoverAsync(socket, channel, account, token);
            else
                await HandleBackupAsync(socket, channel, account, token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (WebSocketException) when (socket.State is WebSocketState.Aborted or WebSocketState.Closed)
        {
        }
    }

    private async Task DiscoverAsync(Socket socket, ClientConnection connection, Account account, CancellationToken token)
    {
        var packet = await ReadPacketAsync(socket, token);
        if (packet is null)
            return;
        var request = ClientRequest.Parser.ParseFrom(connection.Receive(packet));
        if (request.TokenAck || request.NewE164S.Length % 8 != 0 || request.PrevE164S.Length % 8 != 0 ||
            request.AciUakPairs.Length % 32 != 0)
            return;
        var nextToken = ByteString.CopyFrom(RandomNumberGenerator.GetBytes(32));
        bool valid;
        lock (gate)
        {
            if (!discoveryTokens.TryGetValue(account, out var issued))
                discoveryTokens.Add(account, issued = []);
            valid = request.Token.IsEmpty || issued.Contains(request.Token);
            if (valid)
                issued.Add(nextToken);
        }
        if (!valid)
        {
            await socket.CloseOutputAsync((WebSocketCloseStatus)4101, "invalid token", token);
            return;
        }
        await SendEnclaveMessageAsync(socket, connection, new ClientResponse { Token = nextToken }, token);
        packet = await ReadPacketAsync(socket, token);
        if (packet is null || !ClientRequest.Parser.ParseFrom(connection.Receive(packet)).TokenAck)
            return;

        int count = (request.NewE164S.Length + request.PrevE164S.Length) / 8;
        byte[] response = new byte[count * 40];
        lock (gate)
        {
            FillDiscovery(request.PrevE164S.Span, request.AciUakPairs.Span, response);
            FillDiscovery(request.NewE164S.Span, request.AciUakPairs.Span, response.AsSpan(request.PrevE164S.Length / 8 * 40));
            completedDiscoveries++;
        }
        await SendEnclaveMessageAsync(socket, connection, new ClientResponse
        {
            E164PniAciTriples = ByteString.CopyFrom(response),
            DebugPermitsUsed = (request.NewE164S.Length + (request.Token.IsEmpty ? request.PrevE164S.Length : 0)) / 8
        }, token);
        await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", token);
    }

    private void FillDiscovery(ReadOnlySpan<byte> numbers, ReadOnlySpan<byte> accessKeys, Span<byte> output)
    {
        for (int offset = 0; offset < numbers.Length; offset += 8)
        {
            var number = numbers.Slice(offset, 8);
            var triple = output.Slice(offset / 8 * 40, 40);
            number.CopyTo(triple);
            var e164 = E164.FromBigEndianBytes(number)?.ToString();
            var account = accounts.Values.FirstOrDefault(entry => entry.Number == e164);
            if (account is null)
                continue;
            account.Pni.Uuid.TryWriteBytes(triple[8..24], bigEndian: true, out _);
            if (account.AccessKey is not { } expected)
                continue;
            for (int i = 0; i < accessKeys.Length; i += 32)
            {
                if (new Guid(accessKeys.Slice(i, 16), bigEndian: true) == account.Aci.Uuid &&
                    CryptographicOperations.FixedTimeEquals(accessKeys.Slice(i + 16, 16), expected))
                    account.Aci.Uuid.TryWriteBytes(triple[24..40], bigEndian: true, out _);
            }
        }
    }

    private async Task HandleBackupAsync(Socket socket, ClientConnection connection, Account account, CancellationToken token)
    {
        while (await ReadPacketAsync(socket, token) is { } packet)
        {
            var request = SvrRequest.Parser.ParseFrom(connection.Receive(packet));
            Response response;
            lock (gate)
            {
                if (!backups.TryGetValue(account, out var backup))
                    backups[account] = backup = new();
                response = backup.Reply(request);
            }
            await SendEnclaveMessageAsync(socket, connection, response, token);
        }
    }

    private static ValueTask SendPacketAsync(Socket socket, ReadOnlyMemory<byte> packet, CancellationToken token) =>
        socket.SendAsync(packet, WebSocketMessageType.Binary, true, token);

    private static ValueTask SendEnclaveMessageAsync(Socket socket, ClientConnection connection, IMessage message, CancellationToken token) =>
        SendPacketAsync(socket, connection.Send(message.ToByteArray()), token);
}
