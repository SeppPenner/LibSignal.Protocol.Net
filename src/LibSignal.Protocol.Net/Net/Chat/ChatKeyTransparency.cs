// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/keytrans.rs, rust/net/chat/src/api/keytrans/{monitor_and_search,verify_ext,maybe_partial}.rs,
// rust/net/chat/src/ws/keytrans.rs and rust/net/chat/src/grpc/keytrans.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.KeyTrans;
using LibSignal.KeyTrans.Proto;
using KtGrpc = LibSignal.Net.Grpc.KeyTransparencyService;

namespace LibSignal.Net;

/// <summary>A phone number and the unidentified access key used to look it up.</summary>
/// <param name="Number">The phone number in international format.</param>
/// <param name="AccessKey">The recipient's 16-byte unidentified access key.</param>
public sealed record KeyTransparencyPhone(E164 Number, ReadOnlyMemory<byte> AccessKey);

/// <summary>Verified transparency state for an account and its known identifiers.</summary>
/// <param name="Aci">Monitoring state for the account identifier.</param>
/// <param name="Phone">Monitoring state for its phone number, if verified.</param>
/// <param name="UsernameHash">Monitoring state for its username hash, if verified.</param>
/// <param name="TreeHead">The latest authenticated tree head for this account.</param>
public sealed record KeyTransparencyAccount(KeyMonitoringState Aci, KeyMonitoringState? Phone,
    KeyMonitoringState? UsernameHash, VerifiedTreeHead TreeHead)
{
    /// <summary>Restores account monitoring state from trusted local storage.</summary>
    public static KeyTransparencyAccount FromStored(StoredAccountData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        return new KeyTransparencyAccount(
            KeyMonitoringState.FromStored(data.Aci ?? throw new KeyTransparencyException("Missing stored ACI state.")),
            data.E164 is null ? null : KeyMonitoringState.FromStored(data.E164),
            data.UsernameHash is null ? null : KeyMonitoringState.FromStored(data.UsernameHash),
            VerifiedTreeHead.FromStored(data.LastTreeHead ?? throw new KeyTransparencyException("Missing stored tree head.")));
    }

    /// <summary>Serializes account monitoring state for storage.</summary>
    public StoredAccountData ToStored(DateTimeOffset storedAt) => new()
    {
        Aci = Aci.ToStored(),
        E164 = Phone?.ToStored(),
        UsernameHash = UsernameHash?.ToStored(),
        LastTreeHead = TreeHead.ToStored(storedAt),
    };
}

/// <summary>A verified key transparency account and any optional identifiers omitted by the service.</summary>
/// <param name="Account">The authenticated monitoring state.</param>
/// <param name="MissingPhone">Whether the service omitted a requested phone number proof.</param>
/// <param name="MissingUsernameHash">Whether the service omitted a requested username hash proof.</param>
public sealed record KeyTransparencySearchResult(KeyTransparencyAccount Account, bool MissingPhone, bool MissingUsernameHash);

internal interface IKeyTransparencyQueries
{
    Task<VerifiedTreeHead> GetDistinguishedAsync(VerifiedTreeHead? last, CancellationToken cancellationToken);

    Task<KeyTransparencySearchResult> SearchAsync(Aci aci, PublicKey key, VerifiedTreeHead distinguished,
        KeyTransparencyPhone? phone, ReadOnlyMemory<byte>? usernameHash, KeyTransparencyAccount? previous,
        CancellationToken cancellationToken);

    Task<KeyTransparencyAccount> MonitorAsync(Aci aci, KeyTransparencyAccount account, VerifiedTreeHead distinguished,
        E164? phone, ReadOnlyMemory<byte>? usernameHash, CancellationToken cancellationToken);
}

/// <summary>Fetches and verifies key transparency responses over an unauthenticated chat connection.</summary>
public sealed class ChatKeyTransparency : IKeyTransparencyQueries
{
    private const string GrpcPath = "/kt_query.KeyTransparencyQueryService/";
    private readonly ChatConnection chat;
    private readonly KeyTransparency verifier;
    private readonly TimeProvider clock;
    private readonly bool acceptGzip;
    private static readonly IReadOnlyDictionary<string, string> Headers = new Dictionary<string, string>
    {
        ["content-type"] = "application/json",
        ["accept"] = "application/json",
    };

    /// <summary>Creates a key transparency client from an unauthenticated connection and a service verifier.</summary>
    public ChatKeyTransparency(ChatConnection chat, KeyTransparency verifier, TimeProvider? clock = null,
        bool acceptGzip = false)
    {
        ArgumentNullException.ThrowIfNull(chat);
        ArgumentNullException.ThrowIfNull(verifier);
        if (chat.IsAuthenticated)
            throw new ArgumentException("Key transparency requires an unauthenticated chat connection.", nameof(chat));
        this.chat = chat;
        this.verifier = verifier;
        this.clock = clock ?? TimeProvider.System;
        this.acceptGzip = acceptGzip || chat.OfferKeyTransparencyCompression;
    }

    /// <summary>Fetches the distinguished tree head used as a baseline for search and monitoring.</summary>
    public async Task<VerifiedTreeHead> GetDistinguishedAsync(VerifiedTreeHead? last = null, CancellationToken cancellationToken = default)
    {
        DistinguishedResponse response = await FetchDistinguishedAsync(last, cancellationToken).ConfigureAwait(false);
        return verifier.VerifySearch(KeyTransparency.DistinguishedKey,
            response.Distinguished ?? throw new KeyTransparencyException("Missing distinguished search proof."),
            response.TreeHead ?? throw new KeyTransparencyException("Missing distinguished tree head."),
            clock.GetUtcNow(), distinguished: last).TreeHead;
    }

    internal async Task<DistinguishedResponse> FetchDistinguishedAsync(VerifiedTreeHead? last, CancellationToken cancellationToken)
    {
        DistinguishedResponse response;
        if (chat.GrpcFor("grpc.KeyTransparencyQueryServiceSearchV2") is { } grpc)
        {
            var request = new KtGrpc.DistinguishedRequest();
            if (last is not null)
                request.Last = last.Size;
            var grpcResponse = await grpc.CallCoreAsync(GrpcPath + "DistinguishedV2", request,
                KtGrpc.DistinguishedResponse.Parser, acceptGzip, cancellationToken, anonymous: true).ConfigureAwait(false);
            response = DistinguishedResponse.Parser.ParseFrom(grpcResponse.ToByteArray());
        }
        else
        {
            string query = last is null ? "" : string.Create(CultureInfo.InvariantCulture, $"lastTreeHeadSize={last.Size}");
            response = await CallWebSocketAsync(HttpMethod.Get, "/v1/key-transparency/distinguished?" + query,
                null, DistinguishedResponse.Parser, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    /// <summary>Searches for the account identity key and any requested phone number or username hash mappings.</summary>
    public async Task<KeyTransparencySearchResult> SearchAsync(Aci aci, PublicKey identityKey,
        VerifiedTreeHead distinguished, KeyTransparencyPhone? phone = null, ReadOnlyMemory<byte>? usernameHash = null,
        KeyTransparencyAccount? previous = null, CancellationToken cancellationToken = default)
    {
        SearchResponse response = await FetchSearchAsync(aci, identityKey, distinguished, phone, usernameHash, previous, cancellationToken)
            .ConfigureAwait(false);
        return VerifySearch(aci, identityKey, distinguished, phone?.Number, usernameHash, previous, response);
    }

    internal async Task<SearchResponse> FetchSearchAsync(Aci aci, PublicKey identityKey, VerifiedTreeHead distinguished,
        KeyTransparencyPhone? phone, ReadOnlyMemory<byte>? usernameHash, KeyTransparencyAccount? previous, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identityKey);
        ArgumentNullException.ThrowIfNull(distinguished);
        if (phone is not null && phone.AccessKey.Length != 16)
            throw new ArgumentException("Expected a 16-byte unidentified access key.", nameof(phone));
        if (usernameHash is { Length: not 32 })
            throw new ArgumentException("Expected a 32-byte username hash.", nameof(usernameHash));

        SearchResponse response;
        if (chat.GrpcFor("grpc.KeyTransparencyQueryServiceSearchV2") is { } grpc)
        {
            var consistency = new KtGrpc.ConsistencyParameters { Distinguished = distinguished.Size };
            if (previous is not null)
                consistency.Last = previous.TreeHead.Size;
            var request = new KtGrpc.SearchRequest
            {
                Aci = ByteString.CopyFrom(aci.ToBinary()),
                AciIdentityKey = ByteString.CopyFrom(identityKey.Serialize()),
                Consistency = consistency,
            };
            if (phone is not null)
                request.E164SearchRequest = new KtGrpc.E164SearchRequest
                {
                    E164 = phone.Number.ToString(),
                    UnidentifiedAccessKey = ByteString.CopyFrom(phone.AccessKey.Span),
                };
            if (usernameHash is { } hash)
                request.UsernameHash = ByteString.CopyFrom(hash.Span);
            var grpcResponse = await grpc.CallCoreAsync(GrpcPath + "SearchV2", request,
                KtGrpc.SearchResponseV2.Parser, acceptGzip, cancellationToken, anonymous: true).ConfigureAwait(false);
            if (grpcResponse.PermissionDenied is not null)
                throw GrpcResponseError(403, "The key transparency service denied the search.");
            response = SearchResponse.Parser.ParseFrom((grpcResponse.SearchResponse ??
                throw GrpcResponseError(200, "Missing key transparency search response.")).ToByteArray());
        }
        else
        {
            var request = new Dictionary<string, object>
            {
                ["aci"] = aci.ToString(),
                ["aciIdentityKey"] = Convert.ToBase64String(identityKey.Serialize()),
                ["distinguishedTreeHeadSize"] = distinguished.Size,
            };
            if (previous is not null)
                request["lastTreeHeadSize"] = previous.TreeHead.Size;
            if (phone is not null)
            {
                request["e164"] = phone.Number.ToString();
                request["unidentifiedAccessKey"] = Convert.ToBase64String(phone.AccessKey.Span);
            }
            if (usernameHash is { } hash)
                request["usernameHash"] = Base64Url(hash.Span);
            response = await CallWebSocketAsync(HttpMethod.Post, "/v1/key-transparency/search",
                JsonSerializer.SerializeToUtf8Bytes(request), SearchResponse.Parser, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    internal KeyTransparencySearchResult VerifySearch(Aci aci, PublicKey identityKey, VerifiedTreeHead distinguished,
        E164? phone, ReadOnlyMemory<byte>? usernameHash, KeyTransparencyAccount? previous, SearchResponse response)
    {
        if (phone is null && response.E164 is not null || usernameHash is null && response.UsernameHash is not null)
            throw new KeyTransparencyException("A search response includes a mapping that was not requested.");

        FullTreeHead head = response.TreeHead ?? throw new KeyTransparencyException("Missing search tree head.");
        DateTimeOffset now = clock.GetUtcNow();
        var aciResult = VerifyMapping(AciKey(aci), identityKey.Serialize(), response.Aci ??
            throw new KeyTransparencyException("Missing ACI search proof."), previous?.Aci);
        var phoneResult = phone is { } number && response.E164 is { } phoneProof
            ? VerifyMapping(PhoneKey(number), aci.ToBinary(), phoneProof, previous?.Phone)
            : null;
        var usernameResult = usernameHash is { } hash && response.UsernameHash is { } usernameProof
            ? VerifyMapping(UsernameKey(hash.Span), aci.ToBinary(), usernameProof, previous?.UsernameHash)
            : null;
        if (phoneResult is not null && !aciResult.TreeHead.Root.Equals(phoneResult.TreeHead.Root) ||
            usernameResult is not null && !aciResult.TreeHead.Root.Equals(usernameResult.TreeHead.Root))
            throw new KeyTransparencyException("The account proofs do not agree on the tree root.");
        return new KeyTransparencySearchResult(new KeyTransparencyAccount(aciResult.Monitoring!, phoneResult?.Monitoring,
            usernameResult?.Monitoring, aciResult.TreeHead), (phone is not null) && phoneResult is null,
            usernameHash.HasValue && usernameResult is null);

        KeySearchResult VerifyMapping(ByteString key, byte[] expected, CondensedTreeSearchResponse proof, KeyMonitoringState? state)
        {
            var result = verifier.VerifySearch(key, proof, head, now, previous?.TreeHead, distinguished, state, forceMonitor: true);
            if (result.Value.Length == 0 || result.Value[0] != 0 ||
                !CryptographicOperations.FixedTimeEquals(result.Value.Span[1..], expected))
                throw new KeyTransparencyException("The verified mapping does not match the requested value.");
            return result;
        }
    }

    /// <summary>Monitors the identifiers in a previously verified account state.</summary>
    public async Task<KeyTransparencyAccount> MonitorAsync(Aci aci, KeyTransparencyAccount account,
        VerifiedTreeHead distinguished, E164? phone = null, ReadOnlyMemory<byte>? usernameHash = null,
        CancellationToken cancellationToken = default)
    {
        ChatMonitorResponse response = await FetchMonitorAsync(aci, account, distinguished, phone, usernameHash, cancellationToken)
            .ConfigureAwait(false);
        ByteString aciKey = AciKey(aci);
        ByteString? phoneKey = phone is { } number ? PhoneKey(number) : null;
        ByteString? usernameKey = usernameHash is { } hash ? UsernameKey(hash.Span) : null;
        var request = new MonitorRequest();
        var data = new Dictionary<ByteString, KeyMonitoringState>();
        AddKey(aciKey, account.Aci);
        if (phoneKey is not null)
            AddKey(phoneKey, account.Phone!);
        if (usernameKey is not null)
            AddKey(usernameKey, account.UsernameHash!);

        if (response.Aci is null || (phone is not null) != (response.E164 is not null) ||
            usernameHash.HasValue != (response.UsernameHash is not null))
            throw new KeyTransparencyException("The monitor proofs do not match the requested identifiers.");
        var proof = new MonitorResponse { TreeHead = response.TreeHead, Proofs = { response.Aci } };
        if (response.E164 is not null)
            proof.Proofs.Add(response.E164);
        if (response.UsernameHash is not null)
            proof.Proofs.Add(response.UsernameHash);
        proof.Inclusion.AddRange(response.Inclusion);
        KeyMonitorResult verified = verifier.VerifyMonitor(request, proof, data, distinguished, clock.GetUtcNow(), account.TreeHead);
        return new KeyTransparencyAccount(verified.Monitoring[aciKey], phoneKey is null ? null : verified.Monitoring[phoneKey],
            usernameKey is null ? null : verified.Monitoring[usernameKey], verified.TreeHead);

        void AddKey(ByteString key, KeyMonitoringState state)
        {
            request.Keys.Add(new MonitorKey { SearchKey = key, EntryPosition = state.LatestLogPosition, CommitmentIndex = state.Index });
            data.Add(key, state);
        }
    }

    internal async Task<ChatMonitorResponse> FetchMonitorAsync(Aci aci, KeyTransparencyAccount account, VerifiedTreeHead distinguished,
        E164? phone, ReadOnlyMemory<byte>? usernameHash, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(distinguished);
        if ((phone is not null) != (account.Phone is not null) || usernameHash.HasValue != (account.UsernameHash is not null))
            throw new ArgumentException("The supplied identifiers must match the stored account state.", nameof(account));
        if (!MatchesStoredKey(account.Aci, AciKey(aci)) ||
            phone is { } number && !MatchesStoredKey(account.Phone!, PhoneKey(number)) ||
            usernameHash is { } hash && !MatchesStoredKey(account.UsernameHash!, UsernameKey(hash.Span)))
            throw new ArgumentException("The identifier differs from the stored search key.", nameof(account));

        ChatMonitorResponse response;
        if (chat.GrpcFor("grpc.KeyTransparencyQueryServiceSearchV2") is { } grpc)
        {
            var grpcRequest = new KtGrpc.MonitorRequest
            {
                Aci = new KtGrpc.AciMonitorRequest
                {
                    Aci = ByteString.CopyFrom(aci.ToBinary()),
                    EntryPosition = account.Aci.LatestLogPosition,
                    CommitmentIndex = account.Aci.Index,
                },
                Consistency = new KtGrpc.ConsistencyParameters { Last = account.TreeHead.Size, Distinguished = distinguished.Size },
            };
            if (phone is { } e164)
                grpcRequest.E164 = new KtGrpc.E164MonitorRequest
                {
                    E164 = e164.ToString(), EntryPosition = account.Phone!.LatestLogPosition, CommitmentIndex = account.Phone.Index,
                };
            if (usernameHash is { } username)
                grpcRequest.UsernameHash = new KtGrpc.UsernameHashMonitorRequest
                {
                    UsernameHash = ByteString.CopyFrom(username.Span), EntryPosition = account.UsernameHash!.LatestLogPosition,
                    CommitmentIndex = account.UsernameHash.Index,
                };
            var grpcResponse = await grpc.CallCoreAsync(GrpcPath + "MonitorV2", grpcRequest,
                KtGrpc.MonitorResponseV2.Parser, acceptGzip, cancellationToken, anonymous: true).ConfigureAwait(false);
            if (grpcResponse.PermissionDenied is not null)
                throw GrpcResponseError(403, "The key transparency service denied the monitor request.");
            response = ChatMonitorResponse.Parser.ParseFrom((grpcResponse.MonitorResponse ??
                throw GrpcResponseError(200, "Missing key transparency monitor response.")).ToByteArray());
        }
        else
        {
            var body = new Dictionary<string, object>
            {
                ["aci"] = MonitorJson(aci.ToString(), account.Aci),
                ["lastNonDistinguishedTreeHeadSize"] = account.TreeHead.Size,
                ["lastDistinguishedTreeHeadSize"] = distinguished.Size,
            };
            if (phone is { } e164)
                body["e164"] = MonitorJson(e164.ToString(), account.Phone!);
            if (usernameHash is { } username)
                body["usernameHash"] = MonitorJson(Base64Url(username.Span), account.UsernameHash!);
            response = await CallWebSocketAsync(HttpMethod.Post, "/v1/key-transparency/monitor",
                JsonSerializer.SerializeToUtf8Bytes(body), ChatMonitorResponse.Parser, cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    private static bool MatchesStoredKey(KeyMonitoringState state, ByteString key) =>
        state.SearchKey.IsEmpty || state.SearchKey.Equals(key);

    private static ChatResponseException GrpcResponseError(int equivalentStatus, string message) =>
        new(new ChatResponse(equivalentStatus, null, [], null), ChatFailureKind.Unexpected, message);

    /// <summary>Refreshes the distinguished head as needed, monitors familiar mappings, and searches for new or changed ones.</summary>
    public Task<(KeyTransparencySearchResult Result, StoredTreeHead Distinguished)> CheckAsync(Aci aci, PublicKey identityKey,
        KeyTransparencyPhone? phone = null, ReadOnlyMemory<byte>? usernameHash = null, KeyTransparencyAccount? previous = null,
        StoredTreeHead? storedDistinguished = null, bool selfCheck = false, bool phoneDiscoverable = true,
        CancellationToken cancellationToken = default) =>
        CheckAsync(this, clock, aci, identityKey, phone, usernameHash, previous, storedDistinguished,
            selfCheck, phoneDiscoverable, cancellationToken);

    internal static async Task<(KeyTransparencySearchResult Result, StoredTreeHead Distinguished)> CheckAsync(
        IKeyTransparencyQueries queries, TimeProvider clock, Aci aci, PublicKey identityKey,
        KeyTransparencyPhone? phone, ReadOnlyMemory<byte>? usernameHash, KeyTransparencyAccount? previous,
        StoredTreeHead? storedDistinguished, bool selfCheck, bool phoneDiscoverable, CancellationToken cancellationToken)
    {
        DateTimeOffset now = clock.GetUtcNow();
        VerifiedTreeHead? baseline = storedDistinguished is null ? null : VerifiedTreeHead.FromStored(storedDistinguished);
        bool refresh = storedDistinguished is null ||
            Math.Max(0, now.ToUnixTimeMilliseconds() - (decimal)storedDistinguished.StoredAtMs) > (decimal)TimeSpan.FromDays(14).TotalMilliseconds;
        VerifiedTreeHead distinguished = refresh
            ? await queries.GetDistinguishedAsync(baseline, cancellationToken).ConfigureAwait(false)
            : baseline!;
        KeyTransparencySearchResult result;
        if (previous is null || !previous.Aci.SearchKey.Equals(AciKey(aci)))
        {
            result = await queries.SearchAsync(aci, identityKey, distinguished, phone, usernameHash, previous: null, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            bool monitorPhone = phone is not null && previous.Phone?.SearchKey.Equals(PhoneKey(phone.Number)) == true;
            bool monitorUser = usernameHash is { } hash && previous.UsernameHash?.SearchKey.Equals(UsernameKey(hash.Span)) == true;
            var selected = previous with
            {
                Phone = monitorPhone ? previous.Phone : null,
                UsernameHash = monitorUser ? previous.UsernameHash : null,
            };
            result = await MonitorThenSearchAsync(queries, aci, identityKey, distinguished, selected,
                (monitorPhone ? phone : null, monitorUser ? usernameHash : null),
                (monitorPhone ? null : phone, monitorUser ? null : usernameHash), selfCheck, cancellationToken).ConfigureAwait(false);
        }

        if (selfCheck && !phoneDiscoverable)
            result = result with { MissingPhone = false };
        return (result, refresh ? distinguished.ToStored(now) : storedDistinguished!.Clone());
    }

    internal static async Task<KeyTransparencySearchResult> MonitorThenSearchAsync(IKeyTransparencyQueries queries,
        Aci aci, PublicKey identityKey, VerifiedTreeHead distinguished, KeyTransparencyAccount previous,
        (KeyTransparencyPhone? Phone, ReadOnlyMemory<byte>? Username) monitor,
        (KeyTransparencyPhone? Phone, ReadOnlyMemory<byte>? Username) search, bool selfCheck, CancellationToken cancellationToken)
    {
        Trace.TraceInformation("Stored versions: {0}", FormatVersions(previous.Aci.GreatestVersion,
            previous.Phone?.GreatestVersion, previous.UsernameHash?.GreatestVersion));
        var monitored = await queries.MonitorAsync(aci, previous, distinguished, monitor.Phone?.Number,
            monitor.Username, cancellationToken).ConfigureAwait(false);
        Trace.TraceInformation("Updated versions: {0}", FormatVersions(monitored.Aci.GreatestVersion,
            monitored.Phone?.GreatestVersion, monitored.UsernameHash?.GreatestVersion));
        if (monitored.Aci.GreatestVersion < previous.Aci.GreatestVersion ||
            monitored.Phone?.GreatestVersion < previous.Phone?.GreatestVersion ||
            monitored.UsernameHash?.GreatestVersion < previous.UsernameHash?.GreatestVersion)
            throw new KeyTransparencyException("A monitored key version decreased.");

        bool changed = monitored.Aci.GreatestVersion > previous.Aci.GreatestVersion ||
            monitored.Phone?.GreatestVersion > previous.Phone?.GreatestVersion ||
            monitored.UsernameHash?.GreatestVersion > previous.UsernameHash?.GreatestVersion;
        if (changed && selfCheck)
            throw new KeyTransparencyException("A key version changed during self-monitoring.");

        monitored = MergeAccounts(previous, monitored, preserveAci: false);
        if (changed || search.Phone is not null || search.Username.HasValue)
        {
            return await SearchAfterMonitorAsync(queries, aci, identityKey, distinguished,
                search.Phone ?? (changed ? monitor.Phone : null), search.Username ?? (changed ? monitor.Username : null),
                monitored, changed, cancellationToken).ConfigureAwait(false);
        }
        return new KeyTransparencySearchResult(monitored, false, false);
    }

    internal static string FormatVersions(uint? aci, uint? phone, uint? username)
    {
        static string Format(uint? version) => version?.ToString(CultureInfo.InvariantCulture) ?? "_";
        return $"[aci: {Format(aci)}, e164: {Format(phone)}, username_hash: {Format(username)}]";
    }

    internal static async Task<KeyTransparencySearchResult> SearchAfterMonitorAsync(IKeyTransparencyQueries queries,
        Aci aci, PublicKey identityKey, VerifiedTreeHead distinguished, KeyTransparencyPhone? phone,
        ReadOnlyMemory<byte>? usernameHash, KeyTransparencyAccount monitored, bool changed, CancellationToken cancellationToken)
    {
        var result = await queries.SearchAsync(aci, identityKey, distinguished, phone, usernameHash, monitored,
            cancellationToken).ConfigureAwait(false);
        var merged = MergeAccounts(monitored, result.Account, preserveAci: !changed);
        if (changed)
            merged = merged with
            {
                Phone = result.MissingPhone ? null : merged.Phone,
                UsernameHash = result.MissingUsernameHash ? null : merged.UsernameHash,
            };
        return result with { Account = merged };
    }

    internal static KeyTransparencyAccount MergeAccounts(KeyTransparencyAccount earlier, KeyTransparencyAccount later,
        bool preserveAci)
    {
        if (later.TreeHead.Size < earlier.TreeHead.Size)
            throw new KeyTransparencyException("The monitored account tree size decreased.");
        return new KeyTransparencyAccount(preserveAci ? earlier.Aci : later.Aci, later.Phone ?? earlier.Phone,
            later.UsernameHash ?? earlier.UsernameHash, later.TreeHead);
    }

    private async Task<T> CallWebSocketAsync<T>(HttpMethod method, string path, ReadOnlyMemory<byte>? body,
        MessageParser<T> parser, CancellationToken cancellationToken) where T : IMessage<T>
    {
        var response = await chat.SendAsync(method, path, body, Headers, cancellationToken).ConfigureAwait(false);
        using JsonDocument document = ChatConnection.ParseJson(response);
        if (document.RootElement.ValueKind != JsonValueKind.Object ||
            !document.RootElement.TryGetProperty("serializedResponse", out var encoded) ||
            encoded.ValueKind != JsonValueKind.String)
            throw new InvalidDataException("Missing or invalid serialized key transparency response.");
        string value = encoded.GetString()!;
        try
        {
            byte[] decoded = Convert.FromBase64String(value.PadRight((value.Length + 3) / 4 * 4, '='));
            if (!Convert.ToBase64String(decoded).AsSpan().TrimEnd('=').SequenceEqual(value))
                throw new FormatException("Expected unpadded standard Base64.");
            return parser.ParseFrom(decoded);
        }
        catch (Exception error) when (error is FormatException or InvalidProtocolBufferException)
        {
            throw new InvalidDataException("Invalid serialized key transparency response.", error);
        }
    }

    private static object MonitorJson(string value, KeyMonitoringState state) => new
    {
        value,
        entryPosition = state.LatestLogPosition,
        commitmentIndex = Convert.ToBase64String(state.Index.Span).TrimEnd('='),
    };

    private static ByteString AciKey(Aci aci) => ByteString.CopyFrom([(byte)'a', .. aci.ToBinary()]);
    private static ByteString PhoneKey(E164 phone) => ByteString.CopyFrom([(byte)'n', .. Encoding.ASCII.GetBytes(phone.ToString())]);
    private static ByteString UsernameKey(ReadOnlySpan<byte> hash) => ByteString.CopyFrom([(byte)'u', .. hash]);
    internal static string Base64Url(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
