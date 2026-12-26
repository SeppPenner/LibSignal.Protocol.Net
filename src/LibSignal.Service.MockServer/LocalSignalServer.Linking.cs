// SPDX-License-Identifier: AGPL-3.0-only

using System.Buffers.Binary;
using System.Text.Json;
using System.Threading.Channels;
using Google.Protobuf;
using LibSignal.Net.Grpc.Device;
using LibSignal.Net.Proto.Chat;
using LibSignal.Service.Proto.Provisioning;
using Microsoft.AspNetCore.Http;

namespace LibSignal.Service.MockServer;

public sealed partial class LocalSignalServer
{
    private readonly Dictionary<string, ChannelWriter<WebSocketMessage>> provisioning = [];
    private readonly Dictionary<string, LinkCode> linkCodes = [];
    private readonly Dictionary<string, Device> linkedByToken = [];

    private async Task ProvisioningAsync(HttpContext context)
    {
        if (!context.WebSockets.IsWebSocketRequest)
        {
            context.Response.StatusCode = 400;
            return;
        }

        string address = Guid.NewGuid().ToString("N");
        using var socket = await context.WebSockets.AcceptWebSocketAsync();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, app.Lifetime.ApplicationStopping);
        var outgoing = Channel.CreateUnbounded<WebSocketMessage>(new() { SingleReader = true });
        lock (gate)
        {
            outgoing.Writer.TryWrite(Request(++nextRequestId, "/v1/address", new ProvisioningAddress { Address = address }.ToByteString()));
            provisioning.Add(address, outgoing.Writer);
        }
        var sending = SendFramesAsync(socket, outgoing.Reader, lifetime.Token);
        try
        {
            while (await ReadFrameAsync(socket, lifetime.Token) is { } message)
            {
                if (message is { Type: WebSocketMessage.Types.Type.Request, Request: { } req })
                {
                    outgoing.Writer.TryWrite(new()
                    {
                        Type = WebSocketMessage.Types.Type.Response,
                        Response = new() { Id = req.Id, Status = 200 }
                    });
                }
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
        }
        catch (System.Net.WebSockets.WebSocketException) when (socket.State is
            System.Net.WebSockets.WebSocketState.Aborted or System.Net.WebSockets.WebSocketState.Closed)
        {
        }
        finally
        {
            lock (gate)
                provisioning.Remove(address);
            outgoing.Writer.TryComplete();
            await lifetime.CancelAsync();
            await sending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private Reply CreateLinkCode(Device? device)
    {
        if (device?.Id != 1)
            return new(403);
        string verificationCode = Guid.NewGuid().ToString("N");
        string tokenIdentifier = Guid.NewGuid().ToString("N");
        linkCodes.Add(verificationCode, new(device.Account, tokenIdentifier));
        return Json(new { verificationCode, tokenIdentifier });
    }

    private Reply Provision(string address, ByteString body, Device? device)
    {
        if (device?.Id != 1)
            return new(403);
        if (!provisioning.TryGetValue(Uri.UnescapeDataString(address), out var channel))
            return new(404);
        using var json = ReadJson(body);
        var message = ByteString.FromBase64(Field(json.RootElement, "body"));
        return new(channel.TryWrite(Request(++nextRequestId, "/v1/message", message)) ? 200 : 404);
    }

    private Reply Link(ByteString body, string authorization)
    {
        var (aci, password) = Basic(authorization);
        using var json = ReadJson(body);
        string code = Field(json.RootElement, "verificationCode");
        if (password.Length == 0 || !linkCodes.TryGetValue(code, out var link) || aci != link.Account.Aci.ToString())
            return new(403);
        var account = link.Account;
        int free = Enumerable.Range(2, 126).FirstOrDefault(index => !account.Devices.ContainsKey((byte)index));
        if (free == 0)
            return new(411);
        var device = NewDevice(account, (byte)free, password, json.RootElement);
        if (TryValue(json.RootElement.GetProperty("accountAttributes"), "name", out var name))
            device.EncryptedName = ByteString.FromBase64(name.GetString()!);
        account.Devices.Add(device.Id, device);
        linkedByToken.Add(link.Token, device);
        linkCodes.Remove(code);
        return Json(new { uuid = account.Aci.Uuid, pni = account.Pni.Uuid, deviceId = device.Id });
    }

    private Reply WaitForLinkedDevice(string token, Device? source)
    {
        if (source?.Id != 1)
            return new(403);
        if (!linkedByToken.TryGetValue(token, out var device) || device.Account != source.Account)
            return new(204);
        return Json(new
        {
            id = device.Id,
            name = device.EncryptedName.ToBase64(),
            lastSeen = Now,
            registrationId = device.Aci.RegistrationId
        });
    }

    private async Task GrpcAsync(HttpContext context)
    {
        using var input = new MemoryStream();
        await context.Request.Body.CopyToAsync(input, context.RequestAborted);
        string path = context.Request.Path;
        var bytes = input.ToArray();
        if (bytes.Length < 5 || bytes[0] != 0 || BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(1)) != bytes.Length - 5)
        {
            await WriteGrpcReplyAsync(context, 3, null);
            return;
        }
        if (path.StartsWith("/org.signal.chat.provisioning.", StringComparison.Ordinal))
        {
            await ProvisioningGrpcAsync(context, path, bytes.AsMemory(5));
            return;
        }

        IMessage? response = null;
        int grpcStatus;
        lock (gate)
        {
            var device = Authenticate(context.Request.Headers.Authorization.ToString());
            if (device is null)
                grpcStatus = 16;
            else
                (grpcStatus, response) = path.StartsWith("/org.signal.chat.device.Devices/", StringComparison.Ordinal)
                    ? DeviceRpc(path, device, bytes.AsSpan(5))
                    : AccountRpc(path, device.Account, bytes.AsSpan(5));
        }
        await WriteGrpcReplyAsync(context, grpcStatus, response);
    }

    private static async Task WriteGrpcReplyAsync(HttpContext context, int grpcStatus, IMessage? response)
    {
        context.Response.ContentType = "application/grpc";
        if (response is not null)
        {
            await WriteGrpcFrameAsync(context, response);
            context.Response.AppendTrailer("grpc-status", grpcStatus.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        else
            context.Response.Headers["grpc-status"] = grpcStatus.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private static async Task WriteGrpcFrameAsync(HttpContext context, IMessage response)
    {
        var output = new byte[response.CalculateSize() + 5];
        BinaryPrimitives.WriteInt32BigEndian(output.AsSpan(1), output.Length - 5);
        response.WriteTo(output.AsSpan(5));
        await context.Response.Body.WriteAsync(output, context.RequestAborted);
    }

    private static (int, IMessage?) DeviceRpc(string path, Device device, ReadOnlySpan<byte> body)
    {
        switch (path)
        {
            case "/org.signal.chat.device.Devices/GetDevices":
                var response = new GetDevicesResponse();
                response.Devices.AddRange(device.Account.Devices.Values.Select(entry => new GetDevicesResponse.Types.LinkedDevice
                {
                    Id = entry.Id,
                    Name = entry.EncryptedName,
                    LastSeen = Now,
                    RegistrationId = entry.Aci.RegistrationId
                }));
                return (0, response);
            case "/org.signal.chat.device.Devices/RemoveDevice":
                uint id = RemoveDeviceRequest.Parser.ParseFrom(body).Id;
                if (id is < 2 or > 127 || (device.Id != 1 && device.Id != id))
                    return (7, null);
                if (device.Account.Devices.Remove((byte)id, out var removed))
                    removed.Connection?.TryComplete();
                return (0, new RemoveDeviceResponse());
            default:
                return (12, null);
        }
    }

    private sealed record LinkCode(Account Account, string Token);
}
