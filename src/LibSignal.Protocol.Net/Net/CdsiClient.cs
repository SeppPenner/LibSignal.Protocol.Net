// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/src/cdsi.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Net;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net.Proto.Cdsi;

namespace LibSignal.Net;

/// <summary>Pairs an ACI with the access key that authorizes its discovery.</summary>
/// <param name="Aci">The account identifier.</param>
/// <param name="AccessKey">The 16-byte unidentified access key.</param>
public sealed record AciAndAccessKey(Aci Aci, ReadOnlyMemory<byte> AccessKey);

/// <summary>The input to a CDSI discovery request.</summary>
/// <param name="NewNumbers">Phone numbers being queried for the first time.</param>
/// <param name="PreviousNumbers">Phone numbers previously queried using the supplied token.</param>
/// <param name="AccessKeys">The account and access key pairs that authorize ACI discovery.</param>
/// <param name="Token">The previous lookup token, if available.</param>
public sealed record CdsiLookupRequest(IReadOnlyList<E164> NewNumbers, IReadOnlyList<E164> PreviousNumbers,
    IReadOnlyList<AciAndAccessKey> AccessKeys, ReadOnlyMemory<byte> Token = default)
{
    /// <summary>Encodes this request in the CDSI protobuf wire format.</summary>
    public byte[] Serialize()
    {
        byte[] pairs = new byte[checked(AccessKeys.Count * 32)];
        for (int i = 0; i < AccessKeys.Count; i++)
        {
            AciAndAccessKey pair = AccessKeys[i];
            ArgumentOutOfRangeException.ThrowIfNotEqual(pair.AccessKey.Length, 16, nameof(AccessKeys));
            pair.Aci.Uuid.TryWriteBytes(pairs.AsSpan(i * 32, 16), bigEndian: true, out _);
            pair.AccessKey.Span.CopyTo(pairs.AsSpan(i * 32 + 16, 16));
        }
        return new ClientRequest
        {
            AciUakPairs = ByteString.CopyFrom(pairs),
            NewE164S = SerializeNumbers(NewNumbers),
            PrevE164S = SerializeNumbers(PreviousNumbers),
            Token = ByteString.CopyFrom(Token.Span),
        }.ToByteArray();
    }

    private static ByteString SerializeNumbers(IReadOnlyList<E164> numbers)
    {
        byte[] bytes = new byte[checked(numbers.Count * 8)];
        for (int i = 0; i < numbers.Count; i++)
            BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(i * 8), numbers[i].Value);
        return ByteString.CopyFrom(bytes);
    }
}

/// <summary>A phone number and the service identifiers returned by discovery.</summary>
/// <param name="Number">The queried phone number.</param>
/// <param name="Aci">The discovered account identifier, when present.</param>
/// <param name="Pni">The discovered phone number identifier, when present.</param>
public sealed record CdsiRecord(E164 Number, Aci? Aci, Pni? Pni);

/// <summary>The records and permit count returned by a CDSI query.</summary>
/// <param name="Records">The decoded contact records.</param>
/// <param name="DebugPermitsUsed">The number of permits used to process the request.</param>
public sealed record CdsiLookupResponse(IReadOnlyList<CdsiRecord> Records, int DebugPermitsUsed)
{
    /// <summary>Decodes a serialized CDSI client response.</summary>
    public static CdsiLookupResponse Deserialize(ReadOnlySpan<byte> bytes)
    {
        try
        {
            return FromWire(ClientResponse.Parser.ParseFrom(bytes));
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new CdsiException("Invalid CDSI response protobuf.", inner: error);
        }
    }

    internal static CdsiLookupResponse FromWire(ClientResponse response)
    {
        ReadOnlySpan<byte> triples = response.E164PniAciTriples.Span;
        if (triples.Length % 40 != 0)
            throw new CdsiException("Invalid byte length for CDSI response triples.");
        var records = new List<CdsiRecord>(triples.Length / 40);
        while (!triples.IsEmpty)
        {
            E164? number = E164.FromBigEndianBytes(triples[..8]);
            if (number is not null)
            {
                var pni = new Guid(triples.Slice(8, 16), bigEndian: true);
                var aci = new Guid(triples.Slice(24, 16), bigEndian: true);
                records.Add(new CdsiRecord(number, aci == Guid.Empty ? null : new Aci(aci),
                    pni == Guid.Empty ? null : new Pni(pni)));
            }
            triples = triples[40..];
        }
        return new CdsiLookupResponse(records.AsReadOnly(), response.DebugPermitsUsed);
    }
}

/// <summary>An invalid response or server-reported failure during contact discovery.</summary>
public sealed class CdsiException : IOException
{
    internal CdsiException(string message, ushort? closeCode = null, ulong? retryAfter = null, Exception? inner = null)
        : base(message, inner) => (CloseCode, RetryAfterSeconds) = (closeCode, retryAfter);

    /// <summary>Gets the server-supplied close code, if present.</summary>
    public ushort? CloseCode { get; }
    /// <summary>Gets the rate limit delay in seconds, if present.</summary>
    public ulong? RetryAfterSeconds { get; }
}

/// <summary>Runs a single contact discovery request and its token acknowledgement on an attested connection.</summary>
public sealed class CdsiClient : IAsyncDisposable
{
    private readonly EnclaveConnection connection;
    private int state;

    /// <summary>Creates a CDSI lookup client that owns the supplied attested connection.</summary>
    public CdsiClient(EnclaveConnection connection) => this.connection = connection;

    internal static async Task<CdsiClient> ConnectAsync(Func<CancellationToken, Task<EnclaveConnection>> connect,
        CancellationToken cancellationToken)
    {
        try
        {
            return new CdsiClient(await connect(cancellationToken).ConfigureAwait(false));
        }
        catch (SignalUpgradeException error) when (error.StatusCode == HttpStatusCode.TooManyRequests &&
            error.RetryAfterSeconds is { } retryAfter)
        {
            throw new CdsiException("The CDSI server rate-limited the connection.", retryAfter: retryAfter, inner: error);
        }
    }

    /// <summary>Sends the lookup and returns the new token to persist before collecting results.</summary>
    public async Task<byte[]> SendRequestAsync(CdsiLookupRequest request, CancellationToken cancellationToken = default)
    {
        if (Interlocked.CompareExchange(ref state, 1, 0) != 0)
            throw new InvalidOperationException("The CDSI lookup has already started.");
        await connection.SendAsync(request.Serialize(), cancellationToken).ConfigureAwait(false);
        EnclaveFrame frame = await connection.ReceiveAsync(cancellationToken).ConfigureAwait(false);
        var response = new ClientResponse();
        Merge(response, frame);
        if (response.Token.IsEmpty)
            throw new CdsiException("The CDSI server did not issue a lookup token.");
        Volatile.Write(ref state, 2);
        return response.Token.ToByteArray();
    }

    /// <summary>Acknowledges the token and reads the lookup response until the server closes the connection.</summary>
    public async Task<CdsiLookupResponse> CollectAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.CompareExchange(ref state, 3, 2) != 2)
            throw new InvalidOperationException("A CDSI lookup token is required before collecting results.");
        await connection.SendAsync(new ClientRequest { TokenAck = true }.ToByteArray(), cancellationToken).ConfigureAwait(false);
        var response = new ClientResponse();
        Merge(response, await connection.ReceiveAsync(cancellationToken).ConfigureAwait(false));
        while (true)
        {
            EnclaveFrame frame = await connection.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (frame.Type == WebSocketMessageType.Close && frame.CloseCode is null or 1000)
                return CdsiLookupResponse.FromWire(response);
            Merge(response, frame);
        }
    }

    private static void Merge(ClientResponse response, EnclaveFrame frame)
    {
        if (frame.Type == WebSocketMessageType.Close)
            throw CloseError(frame);
        try
        {
            response.MergeFrom(frame.Payload.Span);
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new CdsiException("Invalid CDSI response protobuf.", inner: error);
        }
    }

    private static CdsiException CloseError(EnclaveFrame frame)
    {
        switch (frame.CloseCode)
        {
            case 4003:
                return new CdsiException($"CDSI rejected the request ({frame.CloseReason}).", frame.CloseCode);
            case 4101:
                return new CdsiException("The CDSI lookup token is invalid.", frame.CloseCode);
            case 4013 or 4014:
                return new CdsiException("The CDSI server could not complete the lookup.", frame.CloseCode);
            case 4008 when frame.CloseReason is not null:
                try
                {
                    using JsonDocument document = JsonDocument.Parse(frame.CloseReason);
                    if (document.RootElement.ValueKind == JsonValueKind.Object &&
                        (document.RootElement.TryGetProperty("retry_after", out JsonElement delay) ||
                            document.RootElement.TryGetProperty("retry_after_seconds", out delay)) &&
                        delay.ValueKind == JsonValueKind.Number && delay.TryGetUInt64(out ulong seconds))
                        return new CdsiException("The CDSI server rate-limited the lookup.", frame.CloseCode, seconds);
                }
                catch (JsonException)
                {
                    break;
                }
                break;
        }
        return new CdsiException("The CDSI server closed the connection unexpectedly.", frame.CloseCode);
    }

    /// <summary>Releases the owned attested connection.</summary>
    public ValueTask DisposeAsync() => connection.DisposeAsync();
}
