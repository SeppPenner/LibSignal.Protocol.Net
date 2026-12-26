// SPDX-License-Identifier: AGPL-3.0-only

using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Crypto;
using LibSignal.Service.GroupsV2;
using LibSignal.Service.Keys;
using LibSignal.Service.Link;
using LibSignal.Service.Message;
using LibSignal.Service.Messages;
using LibSignal.Service.MockServer;
using LibSignal.Service.Profiles;
using LibSignal.Service.Proto;
using LibSignal.Service.Provisioning;
using LibSignal.Service.Registration;
using LibSignal.ZkGroup;
using Microsoft.AspNetCore.WebUtilities;
using ServiceSocket = LibSignal.Service.WebSocket.SignalWebSocket;

internal sealed class ConsoleDevice : IAsyncDisposable
{
    private readonly LocalSignalServer server;
    private readonly SignalNetworkOptions options;
    private readonly HttpClient http;
    private readonly ServiceSocket authenticated;
    private readonly ServiceSocket anonymous;
    private readonly SignalGrpcClient grpc;
    private readonly LinkDeviceApi links;
    private readonly SignalServiceAccountManager account;
    private readonly InMemorySignalServiceDataStore stores;
    private readonly ProvisioningAccount provisioningAccount;
    private readonly KeysApi keys;
    private readonly SignalServiceMessageReceiver receiver;
    private IAsyncEnumerator<ChatEvent>? deliveries;

    private ConsoleDevice(LocalSignalServer server, HttpClient http, InMemorySignalServiceDataStore stores,
        DeviceId device, string password, ProvisioningAccount provisioningAccount)
    {
        this.server = server;
        this.http = http;
        this.stores = stores;
        this.provisioningAccount = provisioningAccount;
        Device = device;
        options = NetworkOptions(server);
        var endpoint = new SignalServiceEndpoint(server.Authority);
        var uri = new UriBuilder(endpoint.Address) { Scheme = "wss", Path = "/v1/websocket/" }.Uri;
        var auth = new ChatConnectionOptions { Credentials = SignalCredentials.ForDevice(stores.Aci, device, password) };
        authenticated = new(token => ChatConnection.ConnectAsync(uri, auth, options, token), identified: true);
        anonymous = new(token => ChatConnection.ConnectAsync(uri, new(), options, token), identified: false);
        grpc = new SignalNetwork(SignalEnvironment.Production, options).CreateGrpcClientForEndpoint(endpoint, auth);
        links = new LinkDeviceApi(authenticated, grpc);
        var socket = new PushServiceSocket(http, http, new Dictionary<uint, HttpClient> { [0] = http, [3] = http },
            () => auth.Credentials, "SignalConsoleClient");
        keys = new KeysApi(authenticated, anonymous);
        Sender = new SignalServiceMessageSender(stores, device, new MessageApi(authenticated, anonymous), keys,
            new AttachmentUploader(authenticated, new CdnUploads(socket)));
        receiver = new SignalServiceMessageReceiver(stores, device, [server.SenderTrustRoot], socket);
        var profiles = new ProfileService(authenticated, anonymous, server.ZkGroupPublicParams);
        account = new SignalServiceAccountManager(new AccountApi(authenticated, grpc), links, profiles);
        Groups = new GroupsV2Service(new GroupsV2Api(authenticated, socket), new(server.ZkGroupPublicParams), 32);
    }

    internal Aci Aci => stores.Aci;
    internal ServiceId Id => Aci.ToServiceId();
    internal DeviceId Device { get; }
    internal SenderCertificate Certificate { get; private set; } = null!;
    internal SignalServiceMessageSender Sender { get; }
    internal GroupsV2Service Groups { get; }

    internal static async Task<ConsoleDevice> RegisterAsync(LocalSignalServer server, string phoneNumber, CancellationToken token)
    {
        var http = CreateHttpClient(server);
        ConsoleDevice? client = null;
        try
        {
            var number = E164.Parse(phoneNumber);
            var session = await ServiceRegistrationSession.StartAsync(Registration(http), number, cancellationToken: token);
            await session.RequestCodeAsync(VerificationTransport.Sms, cancellationToken: token);
            await session.VerifyCodeAsync(LocalSignalServer.VerificationCode, token);
            var prepared = PreparedPhoneRegistration.Generate();
            var registered = await session.RegisterAsync(prepared, new(0, true, true, DiscoverableByPhoneNumber: true),
                skipDeviceTransfer: true, cancellationToken: token);
            var metadata = new InMemoryPreKeyRefreshStateStore();
            var stores = await prepared.CreateStoresAsync(registered, metadata);
            var account = new ProvisioningAccount(stores.Aci, prepared.Aci.Identity, prepared.ProfileKey, stores.Pni,
                prepared.Pni.Identity, number, Entropy: prepared.Entropy);
            client = new ConsoleDevice(server, http, stores, new DeviceId(1), prepared.Password, account);
            await client.InitializeAsync(metadata, token);
            return client;
        }
        catch
        {
            if (client is null)
                http.Dispose();
            else
                await client.DisposeAsync();
            throw;
        }
    }

    internal async Task<ConsoleDevice> LinkAsync(string name, CancellationToken token)
    {
        await using var provisioning = await ProvisioningSocket.ConnectAsync(server.Authority, options, token);
        var qr = await provisioning.GetLinkUriAsync(linkAndSync: false, token);
        var query = QueryHelpers.ParseQuery(qr.Query);
        string encoded = query["pub_key"].ToString();
        var publicKey = Convert.FromBase64String(encoded.PadRight((encoded.Length + 3) / 4 * 4, '='));
        var code = await links.GetVerificationCodeAsync(token);
        await links.ProvisionAsync(query["uuid"].ToString(), publicKey, provisioningAccount.ToMessage(code.VerificationCode), token);
        var prepared = await PreparedDeviceLink.ReceiveAsync(provisioning, token);
        var secondaryHttp = CreateHttpClient(server);
        ConsoleDevice? linked = null;
        try
        {
            var id = await prepared.RegisterAsync(Registration(secondaryHttp), name, fetchesMessages: true, cancellationToken: token);
            var confirmed = await links.WaitForLinkedDeviceAsync(code.TokenIdentifier, cancellationToken: token);
            if (confirmed.Id != id.Value)
                throw new InvalidOperationException("The service returned a different linked device ID.");
            ((InMemorySignalServiceAccountDataStore)stores.AciStore).IsMultiDevice = true;
            var metadata = new InMemoryPreKeyRefreshStateStore();
            var secondaryStores = await prepared.CreateStoresAsync(metadata);
            linked = new ConsoleDevice(server, secondaryHttp, secondaryStores, id, prepared.Password, prepared.Account);
            await linked.InitializeAsync(metadata, token);
            return linked;
        }
        catch
        {
            if (linked is null)
                secondaryHttp.Dispose();
            else
                await linked.DisposeAsync();
            throw;
        }
    }

    internal async Task<ReceivedServiceMessage.Success> ReceiveAsync(CancellationToken token)
    {
        if (deliveries is null)
        {
            await authenticated.ConnectAsync(token);
            deliveries = authenticated.ReadDeliveriesAsync(token).GetAsyncEnumerator(token);
        }
        while (await deliveries.MoveNextAsync())
        {
            if (deliveries.Current is not ChatIncomingMessage incoming)
                continue;
            var result = await receiver.ReceiveAsync(Envelope.Parser.ParseFrom(incoming.Envelope.Span), incoming.Timestamp, token);
            if (result is not ReceivedServiceMessage.Success received)
                throw new InvalidOperationException($"Unexpected receipt result {result.GetType().Name}.");
            await incoming.AcknowledgeAsync(200, token);
            return received;
        }
        throw new EndOfStreamException("Chat disconnected while receiving.");
    }

    internal async Task<byte[]> DownloadAsync(SignalServiceAttachmentPointer pointer, CancellationToken token)
    {
        string path = Path.GetTempFileName();
        try
        {
            var digest = pointer.Digest ?? throw new InvalidDataException("Missing attachment digest.");
            using var stream = await receiver.RetrieveAttachmentAsync(pointer, path, 1_000_000, new(digest.Span),
                cancellationToken: token);
            using var plaintext = new MemoryStream();
            await stream.CopyToAsync(plaintext, token);
            return plaintext.ToArray();
        }
        finally
        {
            File.Delete(path);
        }
    }

    internal async Task<ExpiringProfileKeyCredential> CreateProfileAsync(string name, CancellationToken token)
    {
        var key = provisioningAccount.ProfileKey;
        await account.SetProfileAsync(Aci, key, new(name, null, null, null, false, []), cancellationToken: token);
        var profile = await account.GetProfileAsync(Aci, key, requestCredential: true, cancellationToken: token);
        return profile.Credential ?? throw new InvalidDataException("The service omitted the profile credential.");
    }

    internal async Task<GroupsV2AuthorizationString> AuthorizeGroupAsync(GroupSecretParams group, DateTimeOffset now,
        CancellationToken token)
    {
        var credentials = await Groups.GetCredentialsAsync(now, token);
        return Groups.Authorize(group, Aci, stores.Pni, [], now, credentials);
    }

    internal static void EnsureSent(SendMessageResult result)
    {
        if (result is SendMessageResult.Failure failure)
            throw new InvalidOperationException($"Send failed with {failure.Reason}.", failure.Error);
    }

    private async Task InitializeAsync(IPreKeyRefreshStateStore metadata, CancellationToken token)
    {
        await new PreKeyRefreshService(keys, metadata).RefreshAsync(stores, cancellationToken: token);
        Certificate = SenderCertificate.Deserialize(await new CertificateApi(authenticated).GetSenderCertificateAsync(false, token));
    }

    private static RegistrationApiV2 Registration(HttpClient client) =>
        new(new PushServiceSocket(client, client, new Dictionary<uint, HttpClient>(), () => null, "SignalConsoleClient"));

    private static SignalNetworkOptions NetworkOptions(LocalSignalServer server) =>
        new() { Tls = server.Trust, UseIpv6 = false, UseDnsOverHttps = false };

    private static HttpClient CreateHttpClient(LocalSignalServer server) =>
        new SignalNetwork(SignalEnvironment.Production, NetworkOptions(server)).CreateHttpClient(new SignalServiceEndpoint(server.Authority));

    public async ValueTask DisposeAsync()
    {
        if (deliveries is not null)
            await deliveries.DisposeAsync();
        await authenticated.DisposeAsync();
        await anonymous.DisposeAsync();
        grpc.Dispose();
        http.Dispose();
    }
}
