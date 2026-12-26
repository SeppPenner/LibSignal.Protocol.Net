// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/{env,cdsi,svr2,svrb,enclave,ws}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Attest;

namespace LibSignal.Net;

/// <summary>Opens chat, HTTPS and attested enclave connections using a Signal environment.</summary>
public sealed class SignalNetwork
{
    private readonly SignalEnvironment environment;
    private readonly SignalNetworkOptions options;
    internal TimeProvider TimeProvider => options.TimeProvider;

    internal SignalEnvironment Environment => environment;

    /// <summary>Configures connections for the selected Signal environment.</summary>
    public SignalNetwork(SignalEnvironment environment, SignalNetworkOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(environment);
        this.environment = environment;
        this.options = options ?? new SignalNetworkOptions();
        this.options.StartNetworkChangeTracking();
    }

    /// <summary>Connects to the environment's chat service.</summary>
    public Task<ChatConnection> ConnectChatAsync(ChatConnectionOptions? chat = null,
        CancellationToken cancellationToken = default) =>
        ChatConnection.ConnectAsync(environment, chat, options, cancellationToken);

    /// <summary>Warms one TLS route for a subsequent authenticated chat connection without sending device credentials.</summary>
    public Task PreconnectChatAsync(ChatConnectionOptions? chat = null, CancellationToken cancellationToken = default)
    {
        SignalServiceEndpoint service = environment.Chat;
        return SignalWebSocket.PreconnectAsync(service.Address,
            new SignalSockets(options, service.StaticAddresses, service.Address.IdnHost), options,
            (chat ?? new()).Headers()["user-agent"], useHttp2: true, cancellationToken);
    }

    /// <summary>Invalidates cached DNS responses and connection outcomes, at most once per second.</summary>
    public void NotifyNetworkChanged() => options.NotifyNetworkChanged();

    /// <summary>Sets whether new DNS requests and route lookups can use IPv6.</summary>
    public void SetIpv6Enabled(bool enabled) => options.Resolver.SetIpv6Enabled(enabled);

    /// <summary>Creates a pinned HTTP/2 client for gRPC methods on the chat service.</summary>
    public SignalGrpcClient CreateGrpcClient(ChatConnectionOptions? chat = null) =>
        CreateGrpcClientForEndpoint(environment.Chat, chat);

    /// <summary>Creates a pinned HTTP/2 gRPC client for an explicitly selected HTTPS service authority.</summary>
    public SignalGrpcClient CreateGrpcClientForEndpoint(SignalServiceEndpoint service, ChatConnectionOptions? chat = null)
    {
        ArgumentNullException.ThrowIfNull(service);
        var headers = (chat ?? new()).Headers();
        return new SignalGrpcClient(service.Address,
            new HttpMessageInvoker(new SignalSockets(options, service.StaticAddresses, service.Address.IdnHost)
                .CreateHttpServiceHandler(service.Address, headers["user-agent"])),
            headers, options, ownsTransport: true);
    }

    /// <summary>Creates a reusable HTTP client for the selected service, with Signal TLS trust and route settings.</summary>
    public HttpClient CreateHttpClient(SignalServiceEndpoint endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        return new HttpClient(new SignalSockets(options, endpoint.StaticAddresses, endpoint.Address.IdnHost)
            .CreateHttpServiceHandler(endpoint.Address, configuredRoutes: options.Proxy is null ? endpoint.Routes : null))
        {
            BaseAddress = endpoint.Address,
            Timeout = options.RequestTimeout,
            DefaultRequestVersion = endpoint.Address == environment.Chat.Address ? HttpVersion.Version20 : HttpVersion.Version11,
            DefaultVersionPolicy = endpoint.Address == environment.Chat.Address && options.DomainFronting != SignalDomainFronting.Disabled
                ? HttpVersionPolicy.RequestVersionOrLower : HttpVersionPolicy.RequestVersionExact,
        };
    }

    /// <summary>Connects to CDSI and verifies the enclave against the selected environment's measurement.</summary>
    public Task<CdsiClient> ConnectCdsiAsync(EnclaveAuth credentials, CancellationToken cancellationToken = default)
    {
        byte[] measurement = Convert.FromHexString(environment.CdsiMeasurement);
        return CdsiClient.ConnectAsync(token => ConnectEnclaveAsync(environment.Cdsi, EnclaveEndpoint.CdsiPath(measurement),
            credentials, evidence => Cds2Attestation.Start(measurement, evidence.Span, DateTimeOffset.UtcNow),
            token), cancellationToken);
    }

    /// <summary>Connects to the current or previous SVR2 enclave using the configured measurement and Raft policy.</summary>
    public async Task<Svr2Client> ConnectSvr2Async(EnclaveAuth credentials, bool previous = false,
        CancellationToken cancellationToken = default)
    {
        string measurementHex = previous
            ? environment.PreviousSvr2Measurement ?? throw new InvalidOperationException("This environment has no previous SVR2 enclave.")
            : environment.Svr2Measurement;
        byte[] measurement = Convert.FromHexString(measurementHex);
        EnclaveConnection connection = await ConnectEnclaveAsync(environment.Svr2, EnclaveEndpoint.SgxPath(measurement),
            credentials, evidence => Svr2Attestation.Start(measurement, evidence.Span, DateTimeOffset.UtcNow),
            cancellationToken).ConfigureAwait(false);
        return new Svr2Client(connection);
    }

    /// <summary>Creates an independent SVRB backend for each current enclave in the environment.</summary>
    public IReadOnlyList<SvrbClient> CreateSvrbClient(EnclaveAuth credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        return CreateSvrbBackends((measurement, config, cancellation) => ConnectEnclaveAsync(environment.Svrb,
            EnclaveEndpoint.SgxPath(measurement), credentials,
            evidence => Svr2Attestation.Start(measurement, evidence.Span, DateTimeOffset.UtcNow, config),
            cancellation));
    }

    internal IReadOnlyList<SvrbClient> CreateSvrbBackends(
        Func<byte[], RaftConfig, CancellationToken, Task<EnclaveConnection>> connect) =>
        environment.SvrbEnclaves.Select(enclave =>
        {
            byte[] measurement = Convert.FromHexString(enclave.Measurement);
            return new SvrbClient([new SvrbServer(1, cancellation => connect(measurement, enclave.Config, cancellation))]);
        }).ToArray();

    /// <summary>Connects to a custom Nitro service using a trusted PCR map and Raft policy.</summary>
    /// <remarks>Libsignal v0.110.0 has no deployed Nitro endpoints or expected PCR values.</remarks>
    public Task<EnclaveConnection> ConnectNitroAsync(Uri endpoint, EnclaveAuth credentials,
        IReadOnlyDictionary<int, ReadOnlyMemory<byte>> expectedPcrs, RaftConfig raftConfig,
        CancellationToken cancellationToken = default) =>
        ConnectEnclaveAsync(endpoint, [], credentials, options,
            evidence => NitroAttestation.Start(evidence.Span, expectedPcrs, raftConfig, DateTimeOffset.UtcNow),
            cancellationToken);

    /// <summary>Connects to a custom secure enclave WebSocket and authenticates its initial evidence with the supplied policy.</summary>
    public Task<EnclaveConnection> ConnectEnclaveAsync(Uri endpoint, EnclaveAuth credentials,
        Func<ReadOnlyMemory<byte>, EnclaveHandshake> authenticate, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(authenticate);
        if (endpoint is not { IsAbsoluteUri: true, Scheme: "wss", UserInfo.Length: 0 })
            throw new ArgumentException("Expected a secure WebSocket endpoint.", nameof(endpoint));
        return ConnectEnclaveAsync(endpoint, [], credentials, options, authenticate, cancellationToken);
    }

    private Task<EnclaveConnection> ConnectEnclaveAsync(SignalServiceEndpoint service, string path,
        EnclaveAuth credentials, Func<ReadOnlyMemory<byte>, EnclaveHandshake> authenticate, CancellationToken token)
    {
        var uri = new UriBuilder(service.Address) { Scheme = "wss", Path = path }.Uri;
        return ConnectEnclaveAsync(uri, service.StaticAddresses, credentials, options, authenticate, token,
            service.RequiresWebSocketConfirmation);
    }

    internal static async Task<EnclaveConnection> ConnectEnclaveAsync(Uri uri, IReadOnlyList<IPAddress> fallback,
        EnclaveAuth credentials, SignalNetworkOptions options, Func<ReadOnlyMemory<byte>, EnclaveHandshake> authenticate,
        CancellationToken token, bool requireConfirmation = false)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        using var deadline = new CancellationTokenSource(options.ConnectTimeout, options.TimeProvider);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token, deadline.Token);
        var headers = new Dictionary<string, string> { ["authorization"] = credentials.GetAuthorizationHeader() };
        try
        {
            var socket = await SignalWebSocket.ConnectAsync(uri, new SignalSockets(options, fallback), options, headers,
                timeout.Token, requireConfirmation: requireConfirmation).ConfigureAwait(false);
            return await EnclaveConnection.ConnectAsync(socket, authenticate, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException error) when (!token.IsCancellationRequested)
        {
            throw new TimeoutException("The enclave connection timed out.", error);
        }
    }
}
