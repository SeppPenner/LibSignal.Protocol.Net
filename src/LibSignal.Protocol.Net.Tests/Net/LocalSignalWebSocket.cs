// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/testutil/mod.rs and rust/net/tests/fake_transport/mod.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;

namespace LibSignal.Protocol.Net.Tests.Net;

internal sealed class LocalSignalWebSocket : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly X509Certificate2 certificate;
    private readonly CancellationTokenSource timeout;

    internal LocalSignalWebSocket(TimeSpan? timeout = null)
    {
        this.timeout = new CancellationTokenSource(timeout ?? TimeSpan.FromSeconds(15));
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        // Schannel needs a key it can acquire from the certificate.
        certificate = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pkcs12), null);
        listener.Start();
    }

    internal Uri Uri => new($"wss://localhost:{((IPEndPoint)listener.LocalEndpoint).Port}/v1/websocket/");
    internal CancellationToken Token => timeout.Token;
    internal X509Certificate2 Certificate => certificate;
    internal SignalTlsPolicy Trust => SignalTlsPolicy.FromRoots([certificate.RawData]);

    internal Task RunAsync(Func<SslStream, string, CancellationToken, Task> handle) =>
        RunTlsAsync(async (ssl, token) => await handle(ssl, await ReadHeaderAsync(ssl, token), token));

    internal async Task RunTlsAsync(Func<SslStream, CancellationToken, Task> handle, SslProtocols protocol = SslProtocols.Tls13,
        SslApplicationProtocol? alpn = null) =>
        await RunWithSocketAsync((ssl, _, token) => handle(ssl, token), protocol, alpn);

    internal Task RunWithSocketAsync(Func<SslStream, Socket, CancellationToken, Task> handle,
        SslProtocols protocol = SslProtocols.Tls13, SslApplicationProtocol? alpn = null,
        Func<Socket, CancellationToken, Task>? beforeHandshake = null) =>
        RunTcpAsync(async (incoming, token) =>
        {
            if (beforeHandshake is not null)
                await beforeHandshake(incoming.Client, token);
            await using var ssl = new SslStream(incoming.GetStream());
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                EnabledSslProtocols = protocol,
                ServerCertificate = certificate,
                ApplicationProtocols = alpn is { } offered ? [offered] : null,
            }, token);
            await handle(ssl, incoming.Client, token);
        });

    internal async Task RunTcpAsync(Func<TcpClient, CancellationToken, Task> handle)
    {
        using TcpClient incoming = await listener.AcceptTcpClientAsync(Token);
        await handle(incoming, Token);
    }

    internal static async Task<WebSocket> UpgradeAsync(SslStream ssl, string request, string headers, CancellationToken token)
    {
        await UpgradeRawAsync(ssl, request, headers, token);
        return WebSocket.CreateFromStream(ssl, isServer: true, subProtocol: null, keepAliveInterval: Timeout.InfiniteTimeSpan);
    }

    internal static async Task UpgradeRawAsync(SslStream ssl, string request, string headers, CancellationToken token)
    {
        string key = "";
        foreach (string line in request.Split("\r\n"))
            if (line.StartsWith("sec-websocket-key:", StringComparison.OrdinalIgnoreCase))
                key = line[(line.IndexOf(':') + 1)..].Trim();
        if (key.Length == 0)
            throw new InvalidDataException("Missing the WebSocket key.");
        string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        await ssl.WriteAsync(Encoding.ASCII.GetBytes(
            $"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n{headers}\r\n"),
            token);
    }

    internal static async Task<byte[]> ReceiveAsync(WebSocket socket, CancellationToken token)
    {
        byte[] buffer = new byte[4096];
        using var output = new MemoryStream();
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer.AsMemory(), token);
            if (result.MessageType != WebSocketMessageType.Binary)
                throw new InvalidDataException("Expected a binary WebSocket message.");
            output.Write(buffer, 0, result.Count);
            if (result.EndOfMessage)
                return output.ToArray();
        }
    }

    internal static async Task<string> ReadHeaderAsync(Stream stream, CancellationToken token)
    {
        byte[] buffer = new byte[8192];
        for (int i = 0; i < buffer.Length; i++)
        {
            await stream.ReadExactlyAsync(buffer.AsMemory(i, 1), token);
            if (i >= 3 && buffer.AsSpan(i - 3, 4).SequenceEqual("\r\n\r\n"u8))
                return Encoding.ASCII.GetString(buffer, 0, i + 1);
        }
        throw new InvalidDataException("HTTP upgrade headers are too large.");
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        timeout.Cancel();
        listener.Stop();
        certificate.Dispose();
        timeout.Dispose();
    }
}
