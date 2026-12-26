// SPDX-License-Identifier: AGPL-3.0-only

using System.Globalization;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Proto.Chat;
using LibSignal.Protocol;
using LibSignal.Service.Proto;
using LibSignal.Service.Proto.Storage;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using PublicKey = LibSignal.Core.PublicKey;
using Socket = System.Net.WebSockets.WebSocket;

namespace LibSignal.Service.MockServer;

/// <summary>A loopback Signal service with in-memory account, key and message state.</summary>
public sealed partial class LocalSignalServer : IAsyncDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private readonly WebApplication app;
    private readonly X509Certificate2 certificate;
    private readonly object gate = new();
    private readonly Dictionary<string, VerificationSession> sessions = [];
    private readonly Dictionary<string, Account> accounts = [];
    private readonly Dictionary<string, TransparencyReplay> transparency = [];
    private readonly KeyPair root = KeyPair.Generate();
    private readonly KeyPair signer = KeyPair.Generate();
    private readonly ServerCertificate serverCertificate;
    private ulong nextRequestId;
    private int transparencySearches;

    private LocalSignalServer(WebApplication app, X509Certificate2 certificate)
    {
        this.app = app;
        this.certificate = certificate;
        Trust = SignalTlsPolicy.FromRoots([certificate.RawData]);
        serverCertificate = ServerCertificate.Create(1, signer.PublicKey, root.PrivateKey);
    }

    /// <summary>The HTTPS authority allocated to the service on loopback.</summary>
    public Uri Authority => new UriBuilder(app.Urls.Single()) { Host = "localhost" }.Uri;

    /// <summary>The isolated TLS trust policy for this server instance.</summary>
    public SignalTlsPolicy Trust { get; }

    /// <summary>The trusted root for sealed sender certificates issued by this instance.</summary>
    public PublicKey SenderTrustRoot => root.PublicKey;

    /// <summary>The fixed code accepted after a test client requests delivery.</summary>
    public const string VerificationCode = "123456";

    /// <summary>Starts a new loopback HTTPS and WebSocket service on an ephemeral port.</summary>
    public static async Task<LocalSignalServer> StartAsync(CancellationToken cancellationToken = default)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
        var now = DateTimeOffset.UtcNow;
        using var generated = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var certificate = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pkcs12), null);
        var builder = WebApplication.CreateSlimBuilder([]);
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = HttpProtocols.Http1AndHttp2;
            listen.UseHttps(certificate);
        }));
        var app = builder.Build();
        var mock = new LocalSignalServer(app, certificate);
        app.UseWebSockets();
        app.MapWhen(context => context.Request.Path == "/v1/websocket/", branch => branch.Run(mock.ChatAsync));
        app.MapWhen(context => context.Request.Path == "/v1/websocket/provisioning/",
            branch => branch.Run(mock.ProvisioningAsync));
        app.MapWhen(context => context.Request.Path == "/enclave/cdsi" || context.Request.Path == "/enclave/svr2",
            branch => branch.Run(mock.EnclaveAsync));
        app.MapWhen(context => context.Request.Path.StartsWithSegments("/org.signal.chat.device.Devices") ||
            context.Request.Path.StartsWithSegments("/org.signal.chat.account.Accounts") ||
            context.Request.Path.StartsWithSegments("/org.signal.chat.provisioning.ProvisioningAnonymous") ||
            context.Request.Path.StartsWithSegments("/org.signal.chat.provisioning.Provisioning"),
            branch => branch.Run(mock.GrpcAsync));
        app.MapWhen(context => context.Request.Path == "/" || context.Request.Path.StartsWithSegments("/upload") ||
            context.Request.Path.StartsWithSegments("/attachments") || context.Request.Path.StartsWithSegments("/avatars"),
            branch => branch.Run(mock.CdnAsync));
        app.Run(mock.HttpAsync);
        try
        {
            await app.StartAsync(cancellationToken);
            return mock;
        }
        catch
        {
            await mock.DisposeAsync();
            throw;
        }
    }

    /// <summary>Counts the registered accounts.</summary>
    public int AccountCount
    {
        get { lock (gate) return accounts.Count; }
    }

    /// <summary>Counts deliveries awaiting acknowledgement on an account device.</summary>
    public int PendingDeliveries(ServiceId destination, DeviceId device)
    {
        lock (gate)
            return accounts[destination.ToString()].Devices[device.Value].Pending.Count;
    }

    /// <summary>Installs a recorded signed key transparency response for the given search and tree sizes.</summary>
    public void AddKeyTransparencyReplay(Aci aci, ulong distinguishedSize, ulong lastSize, ReadOnlySpan<byte> response)
    {
        lock (gate)
            transparency.Add(aci.ToString(), new(distinguishedSize, lastSize, ByteString.CopyFrom(response)));
    }

    /// <summary>Counts searches that matched a recorded key transparency response.</summary>
    public int KeyTransparencySearches
    {
        get { lock (gate) return transparencySearches; }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await app.StopAsync(deadline.Token);
        }
        finally
        {
            await app.DisposeAsync();
            certificate.Dispose();
        }
    }

    private async Task HttpAsync(HttpContext context)
    {
        using var body = new MemoryStream();
        await context.Request.Body.CopyToAsync(body, context.RequestAborted);
        string authorization = context.Request.Headers.Authorization.ToString();
        Reply reply;
        lock (gate)
            reply = Dispatch(context.Request.Method, context.Request.Path + context.Request.QueryString,
                ByteString.CopyFrom(body.ToArray()), authorization, Authenticate(authorization), []);
        context.Response.StatusCode = reply.Status;
        if (reply.Body is not null)
        {
            context.Response.ContentType = reply.ContentType;
            await context.Response.Body.WriteAsync(reply.Body.Memory, context.RequestAborted);
        }
    }

    private async Task ChatAsync(HttpContext context)
    {
        string authorization = context.Request.Headers.Authorization.ToString();
        Device? device;
        lock (gate)
            device = Authenticate(authorization);
        if (!context.WebSockets.IsWebSocketRequest || (authorization.Length != 0 && device is null))
        {
            context.Response.StatusCode = authorization.Length == 0 ? 400 : 401;
            return;
        }

        context.Response.Headers["x-signal-timestamp"] = Now.ToString(CultureInfo.InvariantCulture);
        using var socket = await context.WebSockets.AcceptWebSocketAsync();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, app.Lifetime.ApplicationStopping);
        var outgoing = Channel.CreateUnbounded<WebSocketMessage>(new() { SingleReader = true });
        lock (gate)
        {
            if (device is not null)
            {
                foreach (var delivery in device.Pending.Values)
                    outgoing.Writer.TryWrite(delivery);
                outgoing.Writer.TryWrite(Request(++nextRequestId, "/api/v1/queue/empty"));
                device.Connection = outgoing.Writer;
            }
        }

        var sending = SendFramesAsync(socket, outgoing.Reader, lifetime.Token);
        try
        {
            while (await ReadFrameAsync(socket, lifetime.Token) is { } message)
            {
                lock (gate)
                {
                    if (message is { Type: WebSocketMessage.Types.Type.Response, Response.Status: 200 })
                        device?.Pending.Remove(message.Response.Id);
                    if (message is { Type: WebSocketMessage.Types.Type.Request, Request: { } req })
                    {
                        var reply = Dispatch(req.Verb, req.Path, req.Body, authorization, device, req.Headers);
                        var response = new WebSocketResponseMessage { Id = req.Id, Status = (uint)reply.Status };
                        if (reply.Body is not null)
                        {
                            response.Body = reply.Body;
                            response.Headers.Add("content-type:" + reply.ContentType);
                        }
                        outgoing.Writer.TryWrite(new() { Type = WebSocketMessage.Types.Type.Response, Response = response });
                    }
                }
            }
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
        }
        catch (WebSocketException) when (socket.State is WebSocketState.Aborted or WebSocketState.Closed)
        {
        }
        finally
        {
            lock (gate)
            {
                if (device?.Connection == outgoing.Writer)
                    device.Connection = null;
            }
            outgoing.Writer.TryComplete();
            await lifetime.CancelAsync();
            await sending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    private static async Task<WebSocketMessage?> ReadFrameAsync(Socket socket, CancellationToken token) =>
        await ReadPacketAsync(socket, token) is { } packet ? WebSocketMessage.Parser.ParseFrom(packet) : null;

    private static async Task<byte[]?> ReadPacketAsync(Socket socket, CancellationToken token)
    {
        using var message = new MemoryStream();
        var buffer = new byte[8192];
        ValueWebSocketReceiveResult result;
        do
        {
            result = await socket.ReceiveAsync(buffer.AsMemory(), token);
            if (result.MessageType != WebSocketMessageType.Binary)
                return null;
            message.Write(buffer, 0, result.Count);
        } while (!result.EndOfMessage);
        return message.ToArray();
    }

    private static async Task SendFramesAsync(Socket socket, ChannelReader<WebSocketMessage> outgoing, CancellationToken token)
    {
        await foreach (var message in outgoing.ReadAllAsync(token))
            await SendFrameAsync(socket, message, token);
    }

    private static ValueTask SendFrameAsync(Socket socket, WebSocketMessage message, CancellationToken token) =>
        socket.SendAsync(message.ToByteArray().AsMemory(), WebSocketMessageType.Binary, true, token);

    private Reply Dispatch(string method, string target, ByteString body, string authorization, Device? device,
        IReadOnlyList<string> headers)
    {
        string[] uri = target.Split('?', 2);
        string[] path = uri[0].Split('/', StringSplitOptions.RemoveEmptyEntries);
        string query = uri.Length == 2 ? uri[1] : "";
        try
        {
            return path switch
            {
                ["v1", "verification", "session", .. var rest] => Verify(method, rest, body),
                ["v1", "registration"] when method == "POST" => Register(body, authorization),
                ["v1", "devices", "link"] when method == "PUT" => Link(body, authorization),
                ["v1", "devices", "provisioning", "code"] when method == "GET" => CreateLinkCode(device),
                ["v1", "provisioning", string address] when method == "PUT" => Provision(address, body, device),
                ["v1", "devices", "wait_for_linked_device", string token] when method == "GET" =>
                    WaitForLinkedDevice(token, device),
                ["v1", "keepalive"] => new(200),
                ["v1", "key-transparency", "search"] when method == "POST" && device is null => ReplayTransparency(body),
                ["v2", "directory", "auth"] when method == "GET" => EnclaveAuthorization(device, cdsi: true),
                ["v2", "svr", "auth"] when method == "GET" => EnclaveAuthorization(device, cdsi: false),
                ["v1", "accounts", "username_hash", "confirm"] when method == "PUT" => ConfirmUsername(device, body),
                ["v1", "accounts", "username_hash", string hash] when method == "GET" && device is null => LookupUsername(hash),
                ["v1", "accounts", "username_link", string handle] when method == "GET" && device is null =>
                    LookupUsernameLink(handle),
                ["ping"] => new(200),
                ["v1", "profile"] when method == "PUT" => ProfileWrite(device, body),
                ["v1", "profile", .. var rest] when method == "GET" => ProfileRead(rest, query, device, headers),
                ["v1", "storage", "auth"] when method == "GET" => StorageAuth(device),
                ["v1", "storage", .. var rest] => StorageRequest(method, rest, query, authorization, body),
                ["v1", "certificate", "auth", "group"] when method == "GET" => GroupCredentials(query, device),
                ["v2", "groups", .. var rest] => GroupRequest(method, rest, query, authorization, body),
                ["v4", "attachments", "form", "upload"] when method == "GET" && device is not null =>
                    CreateAttachmentForm(query),
                ["v1", "certificate", "delivery"] when device is not null => IssueCertificate(device, query),
                ["v2", "keys", .. var rest] => Keys(method, rest, query, body, device, headers),
                ["v1", "messages", "multi_recipient"] when device is null && method == "PUT" =>
                    SendMulti(query, body, headers),
                ["v1", "messages", string destination] when method == "PUT" =>
                    SendSingle(destination, query, body, device, headers),
                _ => new(404)
            };
        }
        catch (Exception error) when (error is JsonException or FormatException or ArgumentException or KeyNotFoundException
            or CryptographicException or InvalidProtocolBufferException)
        {
            return new(400);
        }
    }

    private Device? Authenticate(string authorization)
    {
        var (username, password) = Basic(authorization);
        var parts = username.Split('.', 2);
        if (!accounts.TryGetValue(parts[0], out var account) ||
            !byte.TryParse(parts.Length == 1 ? "1" : parts[1], out byte id) ||
            !account.Devices.TryGetValue(id, out var device) || password != device.Password)
            return null;
        return device;
    }

    private static (string Username, string Password) Basic(string authorization)
    {
        if (!authorization.StartsWith("Basic ", StringComparison.Ordinal))
            return ("", "");
        try
        {
            var fields = Encoding.UTF8.GetString(Convert.FromBase64String(authorization[6..])).Split(':', 2);
            return fields.Length == 2 ? (fields[0], fields[1]) : ("", "");
        }
        catch (FormatException)
        {
            return ("", "");
        }
    }

    private static JsonDocument ReadJson(ByteString body) => JsonDocument.Parse(body.Memory);

    private Reply ReplayTransparency(ByteString body)
    {
        using var request = ReadJson(body);
        var query = request.RootElement;
        if (!transparency.TryGetValue(Field(query, "aci"), out var replay) ||
            query.GetProperty("distinguishedTreeHeadSize").GetUInt64() != replay.DistinguishedSize ||
            query.GetProperty("lastTreeHeadSize").GetUInt64() != replay.LastSize)
            return new(404);
        transparencySearches++;
        return Json(new { serializedResponse = replay.Response.ToBase64().TrimEnd('=') });
    }

    private static string Field(JsonElement value, string name) => value.GetProperty(name).GetString()!;
    private static string Query(string query, string name) =>
        Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(query).GetValueOrDefault(name).ToString();
    private static Reply Json(object value, int status = 200) =>
        new(status, ByteString.CopyFrom(JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions)));
    private static ulong Now => (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    private static WebSocketMessage Request(ulong id, string path, ByteString? body = null)
    {
        var request = new WebSocketRequestMessage { Id = id, Path = path, Verb = "PUT" };
        if (body is not null)
            request.Body = body;
        return new() { Type = WebSocketMessage.Types.Type.Request, Request = request };
    }

    private sealed record Reply(int Status, ByteString? Body = null, string ContentType = "application/json");
    private sealed record TransparencyReplay(ulong DistinguishedSize, ulong LastSize, ByteString Response);

    private sealed class VerificationSession(string number)
    {
        internal string Number { get; } = number;
        internal bool CodeSent { get; set; }
        internal bool Verified { get; set; }
    }

    private sealed class Account(string number, ServiceId aci, ServiceId pni, string aciKey, string pniKey)
    {
        internal string Number { get; } = number;
        internal ServiceId Aci { get; } = aci;
        internal ServiceId Pni { get; } = pni;
        internal string AciKey { get; set; } = aciKey;
        internal string PniKey { get; set; } = pniKey;
        internal Dictionary<byte, Device> Devices { get; } = [];
        internal JsonElement? Profile { get; set; }
        internal string? Avatar { get; set; }
        internal string StoragePassword { get; } = Guid.NewGuid().ToString("N");
        internal StorageManifest? Manifest { get; set; }
        internal Dictionary<ByteString, StorageItem> Records { get; } = [];
        internal byte[]? AccessKey { get; set; }
        internal string CdsiPassword { get; } = Guid.NewGuid().ToString("N");
        internal string SvrPassword { get; } = Guid.NewGuid().ToString("N");
    }

    private sealed class Device(Account account, byte id, string password, DeviceKeys aci, DeviceKeys pni)
    {
        internal Account Account { get; } = account;
        internal byte Id { get; } = id;
        internal string Password { get; } = password;
        internal DeviceKeys Aci { get; } = aci;
        internal DeviceKeys Pni { get; } = pni;
        internal ByteString EncryptedName { get; set; } = ByteString.Empty;
        internal Dictionary<ulong, WebSocketMessage> Pending { get; } = [];
        internal ChannelWriter<WebSocketMessage>? Connection { get; set; }
    }

    private sealed class DeviceKeys(uint registrationId, JsonElement signedPreKey, JsonElement lastResortPreKey)
    {
        internal uint RegistrationId { get; } = registrationId;
        internal JsonElement Signed { get; set; } = signedPreKey;
        internal JsonElement LastResort { get; set; } = lastResortPreKey;
        internal Queue<JsonElement> Ec { get; } = [];
        internal Queue<JsonElement> Kem { get; } = [];
    }
}
