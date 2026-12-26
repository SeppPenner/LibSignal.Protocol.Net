// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/dns.rs and rust/net/infra/src/dns/{custom_resolver,dns_transport_doh,dns_message}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Net;

internal sealed class SignalDns
{
    private static readonly TimeSpan SystemTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan DohTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan BackgroundTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan GracePeriod = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan MaxTtl = TimeSpan.FromMinutes(5);
    private static readonly IPAddress CloudflareV4 = IPAddress.Parse("1.1.1.1");
    private static readonly IPAddress CloudflareV6 = IPAddress.Parse("2606:4700:4700::1111");
    private static readonly byte[] Dns64Prefix = Convert.FromHexString("0064ff9b0000000000000000");
    private bool useIpv6;
    private readonly bool useDoh;
    private readonly TimeSpan systemTimeout;
    private readonly TimeProvider clock;
    private readonly long timeOrigin;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> lookupSystem;
    private readonly Func<string, ushort, CancellationToken, Task<DohAnswer>>? lookupDoh;
    private readonly RouteHistory routes;
    private readonly object sync = new();
    private readonly Dictionary<string, Task<LookupResult>> inFlight = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CacheEntry> cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConditionalWeakTable<IReadOnlyList<IPAddress>, IPAddress[]> staticOrders = new();
    private readonly Random? fallbackRandom;
    private long generation;

    internal readonly record struct DohAnswer(IPAddress[] Addresses, uint TtlSeconds);
    internal readonly record struct LookupResult(IPAddress[] Addresses, SignalDnsSource Source);

    private readonly record struct CacheEntry(IPAddress[] Addresses, TimeSpan Expiration);

    internal SignalDns(bool useIpv6, bool useDoh, TimeProvider clock,
        Func<string, CancellationToken, Task<IPAddress[]>>? lookupSystem = null,
        Func<string, ushort, CancellationToken, Task<DohAnswer>>? lookupDoh = null, TimeSpan? systemTimeout = null,
        Random? fallbackRandom = null)
    {
        this.useIpv6 = useIpv6;
        this.useDoh = useDoh;
        this.systemTimeout = systemTimeout ?? SystemTimeout;
        this.clock = clock;
        timeOrigin = clock.GetTimestamp();
        this.lookupSystem = lookupSystem ?? Dns.GetHostAddressesAsync;
        this.lookupDoh = lookupDoh;
        this.fallbackRandom = fallbackRandom;
        routes = new RouteHistory(clock, dns: true);
    }

    internal async Task<IPAddress[]> ResolveAsync(string host, IReadOnlyList<IPAddress> fallback, CancellationToken cancellationToken) =>
        (await ResolveWithSourceAsync(host, fallback, cancellationToken).ConfigureAwait(false)).Addresses;

    internal async Task<LookupResult> ResolveWithSourceAsync(string host, IReadOnlyList<IPAddress> fallback,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        TaskCompletionSource<LookupResult>? owner = null;
        Task<LookupResult> lookup;
        bool ipv6Enabled;
        long lookupGeneration;
        lock (sync)
        {
            ipv6Enabled = useIpv6;
            lookupGeneration = generation;
            if (IPAddress.TryParse(host, out IPAddress? literal))
                return new(RouteConnector.Interleave([literal], ipv6Enabled).ToArray(), SignalDnsSource.Literal);
            if (inFlight.TryGetValue(host, out Task<LookupResult>? existing))
            {
                lookup = existing;
            }
            else
            {
                owner = new(TaskCreationOptions.RunContinuationsAsynchronously);
                lookup = owner.Task;
                inFlight.Add(host, lookup);
            }
        }
        if (owner is not null)
            _ = PublishLookupAsync(host, owner, ipv6Enabled, lookupGeneration);
        LookupResult result = await lookup.WaitAsync(cancellationToken).ConfigureAwait(false);
        if (result.Addresses.Any(HasDns64Prefix))
            Trace.TraceInformation("Detected DNS64 address synthesis.");
        if (fallback.Count > 0 && result.Addresses.Any(address => !fallback.Contains(address)))
            Trace.TraceWarning("DNS returned addresses outside the static fallback set.");
        return result.Addresses.Length == 0
            ? new(RouteConnector.Interleave(StaticOrder(fallback), ipv6Enabled).ToArray(), SignalDnsSource.Static)
            : result with { Addresses = RouteConnector.Interleave(result.Addresses, ipv6Enabled).ToArray() };
    }

    private IPAddress[] StaticOrder(IReadOnlyList<IPAddress> fallback)
    {
        lock (sync)
            return staticOrders.GetValue(fallback, addresses =>
            {
                var ipv4 = addresses.Where(address => address.AddressFamily == AddressFamily.InterNetwork).ToArray();
                var ipv6 = addresses.Where(address => address.AddressFamily == AddressFamily.InterNetworkV6).ToArray();
                Shuffle(ipv4);
                Shuffle(ipv6);
                return [.. ipv4, .. ipv6];
            });
    }

    private void Shuffle(IPAddress[] addresses)
    {
        for (int index = addresses.Length - 1; index > 0; index--)
        {
            int other = fallbackRandom?.Next(index + 1) ?? RandomNumberGenerator.GetInt32(index + 1);
            (addresses[index], addresses[other]) = (addresses[other], addresses[index]);
        }
    }

    internal static bool HasDns64Prefix(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
            return false;
        Span<byte> bytes = stackalloc byte[16];
        return address.TryWriteBytes(bytes, out _) && bytes.StartsWith(Dns64Prefix);
    }

    internal void OnNetworkChanged()
    {
        lock (sync)
        {
            cache.Clear();
            generation++;
        }
        routes.Reset();
    }

    internal void SetIpv6Enabled(bool enabled)
    {
        lock (sync)
        {
            if (enabled == useIpv6)
                return;
            useIpv6 = enabled;
            inFlight.Clear();
            cache.Clear();
            generation++;
        }
    }

    private async Task PublishLookupAsync(string host, TaskCompletionSource<LookupResult> owner, bool ipv6Enabled,
        long lookupGeneration)
    {
        try
        {
            LookupResult result = await ResolveCoreAsync(host, ipv6Enabled, lookupGeneration).ConfigureAwait(false);
            lock (sync)
            {
                RemoveLookup(host, owner.Task);
                owner.SetResult(result);
            }
        }
        catch (Exception error)
        {
            lock (sync)
            {
                RemoveLookup(host, owner.Task);
                owner.SetException(error);
            }
        }
    }

    private void RemoveLookup(string host, Task<LookupResult> lookup)
    {
        if (inFlight.TryGetValue(host, out Task<LookupResult>? current) && current == lookup)
            inFlight.Remove(host);
    }

    private async Task<LookupResult> ResolveCoreAsync(string host, bool ipv6Enabled, long lookupGeneration)
    {
        using (var system = new CancellationTokenSource(systemTimeout, clock))
        {
            try
            {
                IPAddress[] addresses = await lookupSystem(host, system.Token).WaitAsync(system.Token).ConfigureAwait(false);
                if (addresses.Length != 0)
                    return new(addresses, SignalDnsSource.SystemLookup);
            }
            catch (Exception error) when (error is SocketException or OperationCanceledException)
            {
                // Try the next resolver.
            }
        }

        if (useDoh)
        {
            lock (sync)
            {
                if (lookupGeneration == generation && cache.TryGetValue(host, out CacheEntry cached) && cached.Expiration >= Now)
                    return new(cached.Addresses, SignalDnsSource.Cache);
                if (lookupGeneration == generation)
                    cache.Remove(host);
            }
            var ready = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            Task<IPAddress[]> response = ready.Task.WaitAsync(DohTimeout, clock);
            _ = QueryAndCacheAsync(host, lookupGeneration, ipv6Enabled, ready);
            try
            {
                IPAddress[] addresses = await response.ConfigureAwait(false);
                if (addresses.Length != 0)
                    return new(addresses, SignalDnsSource.DnsOverHttpsLookup);
            }
            catch (TimeoutException)
            {
                // The background lookup can still populate the cache.
            }
        }
        return new([], SignalDnsSource.Static);
    }

    private TimeSpan Now => clock.GetElapsedTime(timeOrigin);

    private async Task QueryAndCacheAsync(string host, long lookupGeneration, bool ipv6Enabled, TaskCompletionSource<IPAddress[]> ready)
    {
        try
        {
            using DohTransport? transport = lookupDoh is null ? await ConnectDohAsync(ipv6Enabled).ConfigureAwait(false) : null;
            Func<string, ushort, CancellationToken, Task<DohAnswer>> query = lookupDoh ?? transport!.QueryAsync;
            TimeSpan started = Now;
            using var deadline = new CancellationTokenSource(BackgroundTimeout, clock);
            var ipv6 = ipv6Enabled ? QueryFamilyAsync(query, host, 28, deadline.Token) : Task.FromResult<CacheEntry?>(null);
            var ipv4 = QueryFamilyAsync(query, host, 1, deadline.Token);
            var first = await Task.WhenAny(ipv6, ipv4).ConfigureAwait(false);
            var second = first == ipv6 ? ipv4 : ipv6;
            CacheEntry? firstAnswer = await first.ConfigureAwait(false);
            if (firstAnswer is { Addresses.Length: > 0 } &&
                await Task.WhenAny(second, Task.Delay(GracePeriod, clock, deadline.Token)).ConfigureAwait(false) != second)
                ready.TrySetResult(firstAnswer.Value.Addresses);

            CacheEntry? secondAnswer = await second.ConfigureAwait(false);
            IPAddress[] addresses = RouteConnector.Interleave(
                [.. firstAnswer?.Addresses ?? [], .. secondAnswer?.Addresses ?? []], ipv6Enabled).ToArray();
            TimeSpan expires = started + MaxTtl;
            if (firstAnswer is { } firstEntry && firstEntry.Expiration < expires)
                expires = firstEntry.Expiration;
            if (secondAnswer is { } secondEntry && secondEntry.Expiration < expires)
                expires = secondEntry.Expiration;
            if (firstAnswer is not null && secondAnswer is not null)
            {
                lock (sync)
                {
                    if (lookupGeneration == generation)
                        cache[host] = new CacheEntry(addresses, expires);
                }
            }
            ready.TrySetResult(addresses);
        }
        catch (Exception error) when (error is IOException or SocketException or AuthenticationException or
            HttpRequestException or OperationCanceledException or TimeoutException)
        {
            ready.TrySetResult([]);
        }
        catch (Exception error)
        {
            ready.TrySetException(error);
        }
    }

    private async Task<CacheEntry?> QueryFamilyAsync(Func<string, ushort, CancellationToken, Task<DohAnswer>> query,
        string host, ushort type, CancellationToken token)
    {
        try
        {
            DohAnswer answer = await query(host, type, token).WaitAsync(token).ConfigureAwait(false);
            return answer.Addresses.Length == 0 ? null : new CacheEntry(answer.Addresses, Now + TimeSpan.FromSeconds(answer.TtlSeconds));
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException or
            InvalidDataException or IOException or SocketException or AuthenticationException or TimeoutException)
        {
            return null;
        }
    }

    internal async Task<T> ConnectDohAsync<T>(bool ipv6Enabled, Func<IPAddress, CancellationToken, Task<T>> connect)
        where T : IAsyncDisposable
    {
        using var deadline = new CancellationTokenSource(DohTimeout, clock);
        IPAddress[] endpoints = ipv6Enabled ? [CloudflareV6, CloudflareV4] : [CloudflareV4];
        var interfaceMonitor = new RouteInterfaceMonitor(clock, routes);
        var candidates = endpoints.Select(ip => new RouteConnector.Candidate<T>(
            new RouteHistory.RouteKey(ip.ToString(), 443, ip.ToString()),
            token => interfaceMonitor.ConnectAsync(ip, attempt => connect(ip, attempt), token))).ToArray();
        return await RouteConnector.RaceAsync<T>([_ => Task.FromResult(candidates)], clock, routes, deadline.Token,
            continueOnInterfaceChange: true).ConfigureAwait(false);
    }

    private Task<DohTransport> ConnectDohAsync(bool ipv6Enabled) => ConnectDohAsync(ipv6Enabled, OpenDohTransportAsync);

    private async Task<DohTransport> OpenDohTransportAsync(IPAddress ip, CancellationToken token)
    {
        long start = clock.GetTimestamp();
        Stream connected = await RouteConnector.ConnectTcpAsync(ip, 443, clock, token).ConfigureAwait(false);
        TimeSpan timeout = RouteConnector.TlsTimeout(clock.GetElapsedTime(start));
        var tls = await RouteConnector.ConnectWithDeadlineAsync(stop => SignalSockets.AuthenticateTlsAsync(connected,
            SignalTlsPolicy.SystemTrust, ip.ToString(), SslApplicationProtocol.Http2, stop, requireAlpn: true), timeout, clock,
            token, "The DNS-over-HTTPS TLS handshake timed out.").ConfigureAwait(false);
        return new DohTransport(ip, tls);
    }

    private sealed class DohTransport : IDisposable, IAsyncDisposable
    {
        private readonly HttpClient client;
        private readonly Uri address;
        private Stream? connection;

        internal DohTransport(IPAddress server, Stream connected)
        {
            address = new UriBuilder("https", server.ToString(), 443, "/dns-query").Uri;
            connection = connected;
            client = new HttpClient(new SocketsHttpHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                UseCookies = false,
                ConnectCallback = (_, _) => ValueTask.FromResult(Interlocked.Exchange(ref connection, null)
                    ?? throw new IOException("The DNS-over-HTTPS connection closed.")),
            }) { MaxResponseContentBufferSize = 10240 };
        }

        internal async Task<DohAnswer> QueryAsync(string host, ushort type, CancellationToken token)
        {
            byte[] query = BuildQuery(host, type);
            using var request = new HttpRequestMessage(HttpMethod.Post, address)
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new ByteArrayContent(query),
            };
            request.Headers.Accept.ParseAdd("application/dns-message");
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            using HttpResponseMessage response = await client.SendAsync(request, token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
                throw new InvalidDataException("The DNS-over-HTTPS server rejected the lookup.");
            DohAnswer answer = ReadAnswer(query, await response.Content.ReadAsByteArrayAsync(token).ConfigureAwait(false), type);
            return answer.Addresses.Length != 0 ? answer : throw new InvalidDataException("The DNS response had no requested addresses.");
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            client.Dispose();
            Interlocked.Exchange(ref connection, null)?.Dispose();
        }

        /// <inheritdoc/>
        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }

    internal static byte[] BuildQuery(string host, ushort type)
    {
        byte[] header = new byte[12];
        // HTTP correlates DoH replies, so the upstream requests use a zero transaction ID.
        header[2] = 1;
        header[5] = 1;
        using var query = new MemoryStream(512);
        query.Write(header);
        string name = host.EndsWith('.') ? host[..^1] : host;
        foreach (string label in name.Split('.'))
        {
            if (label.Length is < 1 or > 63 || label.Any(c => c > 127))
                throw new ArgumentException("Invalid DNS name.", nameof(host));
            query.WriteByte((byte)label.Length);
            query.Write(Encoding.ASCII.GetBytes(label));
        }
        if (query.Length - header.Length >= 255)
            throw new ArgumentException("Invalid DNS name.", nameof(host));
        query.Write([0, (byte)(type >> 8), (byte)type, 0, 1]);
        return query.ToArray();
    }

    internal static IPAddress[] ReadResponse(byte[] query, byte[] response, ushort type) =>
        ReadAnswer(query, response, type).Addresses;

    internal static DohAnswer ReadAnswer(byte[] query, byte[] response, ushort type)
    {
        ReadOnlySpan<byte> packet = response;
        if (packet.Length < query.Length || !packet[..2].SequenceEqual(query.AsSpan(0, 2)) ||
            (packet[2] & 0xFA) != 0x80 || (packet[3] & 0x0F) != 0 ||
            packet[4] != 0 || packet[5] != 1 || !packet[12..query.Length].SequenceEqual(query.AsSpan(12)))
            return new DohAnswer([], 0);

        var addresses = new List<IPAddress>();
        uint ttl = uint.MaxValue;
        int offset = query.Length;
        int answers = Math.Min(1024, (int)BinaryPrimitives.ReadUInt16BigEndian(packet[6..]));
        for (int i = 0; i < answers; i++)
        {
            SkipName(packet, ref offset);
            if (packet.Length - offset < 10)
                throw new InvalidDataException("Truncated DNS record.");
            ushort record = BinaryPrimitives.ReadUInt16BigEndian(packet[offset..]);
            ushort @class = BinaryPrimitives.ReadUInt16BigEndian(packet[(offset + 2)..]);
            uint recordTtl = BinaryPrimitives.ReadUInt32BigEndian(packet[(offset + 4)..]);
            int length = BinaryPrimitives.ReadUInt16BigEndian(packet[(offset + 8)..]);
            offset += 10;
            if (packet.Length - offset < length)
                throw new InvalidDataException("Truncated DNS record data.");
            if (record == type && @class == 1 && length == (type == 1 ? 4 : 16))
            {
                addresses.Add(new IPAddress(packet.Slice(offset, length)));
                ttl = Math.Min(ttl, recordTtl);
            }
            offset += length;
        }
        return new DohAnswer(addresses.ToArray(), ttl);
    }

    private static void SkipName(ReadOnlySpan<byte> packet, ref int offset)
    {
        const int maxPointerFollows = 127;
        int cursor = offset;
        int nameStart = offset;
        int limit = packet.Length;
        int follows = 0;
        while (cursor < limit)
        {
            int length = packet[cursor++];
            if (length == 0)
            {
                if (follows == 0)
                    offset = cursor;
                return;
            }
            if ((length & 0xC0) == 0xC0)
            {
                if (cursor == limit || follows == maxPointerFollows)
                    break;
                int pointer = ((length & 0x3F) << 8) | packet[cursor++];
                if (pointer < 12 || pointer >= nameStart)
                    break;
                if (follows == 0)
                    offset = cursor;
                follows++;
                limit = nameStart;
                nameStart = pointer;
                cursor = pointer;
                continue;
            }
            if (length > 63 || length > limit - cursor)
                break;
            cursor += length;
        }
        throw new InvalidDataException("Invalid DNS response name.");
    }
}
