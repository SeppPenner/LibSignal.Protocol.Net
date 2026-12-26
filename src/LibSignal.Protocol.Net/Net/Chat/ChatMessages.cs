// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/messages.rs and rust/net/chat/src/ws/messages.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.ZkGroup;

namespace LibSignal.Net;

/// <summary>The type of ciphertext sent to an individual device.</summary>
public enum ChatEnvelopeType : byte
{
    /// <summary>A regular session message.</summary>
    DoubleRatchet = 1,
    /// <summary>A session initiation message.</summary>
    PreKey = 3,
    /// <summary>A sealed sender envelope.</summary>
    UnidentifiedSender = 6,
    /// <summary>A plaintext content message.</summary>
    PlaintextContent = 8,
}

/// <summary>One outbound device envelope.</summary>
/// <param name="Type">The type of ciphertext.</param>
/// <param name="DeviceId">The destination device number.</param>
/// <param name="RegistrationId">The destination registration ID.</param>
/// <param name="Content">The serialized ciphertext bytes.</param>
public sealed record ChatDeviceMessage(ChatEnvelopeType Type, DeviceId DeviceId, uint RegistrationId, ReadOnlyMemory<byte> Content);

/// <summary>Authorization supplied when sending sealed sender messages.</summary>
public sealed class SealedSendAuthorization
{
    private SealedSendAuthorization(string? header, string? value)
    {
        Header = header;
        Value = value;
    }

    internal string? Header { get; }
    internal string? Value { get; }

    /// <summary>Marks an anonymous message as a story.</summary>
    public static SealedSendAuthorization Story { get; } = new(null, null);

    /// <summary>Uses the recipient's 16-byte unidentified access key.</summary>
    public static SealedSendAuthorization WithAccessKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 16)
            throw new ArgumentException("Expected a 16-byte unidentified access key.", nameof(key));
        return new SealedSendAuthorization("unidentified-access-key", Convert.ToBase64String(key));
    }

    /// <summary>Uses the zero key for a recipient with unrestricted unidentified access enabled.</summary>
    public static SealedSendAuthorization Unrestricted { get; } = WithAccessKey(new byte[16]);

    /// <summary>Uses a full group send token.</summary>
    public static SealedSendAuthorization WithGroupToken(GroupSendFullToken token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return new SealedSendAuthorization("group-send-token", Convert.ToBase64String(token.Serialize()));
    }
}

public sealed partial class ChatConnection
{
    /// <summary>Sends unsealed ciphertexts to one account over an authenticated connection.</summary>
    public Task SendMessageAsync(ServiceId destination, ulong timestamp, IReadOnlyList<ChatDeviceMessage> messages,
        bool onlineOnly = false, bool urgent = true, CancellationToken cancellationToken = default) =>
        SendSingleAsync(destination, timestamp, messages, null, onlineOnly, urgent, cancellationToken);

    /// <summary>Sends sealed sender envelopes to one account over an unauthenticated connection.</summary>
    public Task SendSealedMessageAsync(ServiceId destination, ulong timestamp, IReadOnlyList<ChatDeviceMessage> messages,
        SealedSendAuthorization authorization, bool onlineOnly = false, bool urgent = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        return SendSingleAsync(destination, timestamp, messages, authorization, onlineOnly, urgent, cancellationToken);
    }

    /// <summary>Sends a multi-recipient sealed sender envelope and returns any unregistered recipients.</summary>
    public async Task<IReadOnlyList<ServiceId>> SendMultiRecipientMessageAsync(ReadOnlyMemory<byte> payload, ulong timestamp,
        SealedSendAuthorization authorization, bool onlineOnly = false, bool urgent = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        RequireAuthentication(false);
        if (authorization.Header is not (null or "group-send-token"))
            throw new ArgumentException("Multi-recipient messages require a group token or story authorization.", nameof(authorization));
        if (GrpcFor("grpc.MessagesAnonymousSendMultiRecipientMessage.2") is { } grpc)
        {
            if (authorization.Header is null && onlineOnly)
                throw new ArgumentException("Stories cannot be sent online-only over gRPC.", nameof(onlineOnly));
            return await SendMultiGrpcAsync(grpc, payload, timestamp, authorization, onlineOnly, urgent, cancellationToken)
                .ConfigureAwait(false);
        }
        string suffix = authorization.Header is null ? "&story=true" : "";
        string path = string.Create(CultureInfo.InvariantCulture,
            $"/v1/messages/multi_recipient?ts={timestamp}&online={(onlineOnly ? "true" : "false")}&urgent={(urgent ? "true" : "false")}{suffix}");
        var response = await SendAsync(HttpMethod.Put, path, payload,
            MakeHeaders("application/vnd.signal-messenger.mrm", authorization), cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is 409 or 410)
            throw ReadMismatch(response, null);
        if (response.StatusCode == 401)
            throw new ChatResponseException(response, ChatFailureKind.ServiceSpecific);
        using JsonDocument document = ParseJson(response);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Expected a JSON object in the response.");
        if (!document.RootElement.TryGetProperty("uuids404", out var ids))
            return [];
        if (ids.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Expected a JSON array of unregistered recipients.");
        return ids.EnumerateArray().Select(id => (id.ValueKind == JsonValueKind.String ? ServiceId.Parse(id.GetString()!) : null) ??
            throw new InvalidDataException("The response contains an invalid service identifier.")).ToArray();
    }

    private async Task SendSingleAsync(ServiceId destination, ulong timestamp, IReadOnlyList<ChatDeviceMessage> messages,
        SealedSendAuthorization? authorization, bool onlineOnly, bool urgent, CancellationToken token, bool sync = false)
    {
        RequireAuthentication(authorization is null);
        ArgumentNullException.ThrowIfNull(messages);
        if (messages.Count == 0 || messages.Any(message => message.DeviceId.Value == 0 ||
            (authorization is null
                ? message.Type is not (ChatEnvelopeType.DoubleRatchet or ChatEnvelopeType.PreKey or ChatEnvelopeType.PlaintextContent)
                : message.Type != ChatEnvelopeType.UnidentifiedSender)))
            throw new ArgumentException("Supply at least one device message of an allowed type.", nameof(messages));
        if (authorization is null)
        {
            bool plaintext = messages[0].Type == ChatEnvelopeType.PlaintextContent;
            if (messages.Skip(1).Any(message => (message.Type == ChatEnvelopeType.PlaintextContent) != plaintext))
                throw new ArgumentException("Plaintext and encrypted device messages require separate sends.", nameof(messages));
        }

        string grpcOverride = authorization is null ? "grpc.MessagesSendMessage" : "grpc.MessagesAnonymousSendSingleRecipientMessage";
        if (GrpcFor(grpcOverride) is { } grpc)
        {
            if (authorization is { Header: null } && onlineOnly)
                throw new ArgumentException("Stories cannot be sent online-only over gRPC.", nameof(onlineOnly));
            await SendSingleGrpcAsync(grpc, destination, timestamp, messages, authorization, onlineOnly, urgent, sync, token)
                .ConfigureAwait(false);
            return;
        }

        string path = $"/v1/messages/{destination}" + (authorization is { Header: null } ? "?story=true" : "");
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            messages = messages.Select(message => new
            {
                type = (byte)message.Type,
                destinationDeviceId = message.DeviceId.Value,
                destinationRegistrationId = message.RegistrationId,
                content = Convert.ToBase64String(message.Content.Span),
            }),
            online = onlineOnly,
            urgent,
            timestamp,
        });
        var response = await SendAsync(HttpMethod.Put, path, body, MakeHeaders("application/json", authorization), token)
            .ConfigureAwait(false);
        if (response.StatusCode is 409 or 410)
            throw ReadMismatch(response, destination);
        if (response.StatusCode == 404 && !sync || response.StatusCode == 401 && authorization is not null)
            throw new ChatResponseException(response, ChatFailureKind.ServiceSpecific);
        if (response.StatusCode == 428 && authorization is null && ReadRateLimitChallenge(response) is { } challenge)
            throw challenge;
        using JsonDocument document = ParseJson(response);
        if (document.RootElement.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Expected a JSON object in the response.");
    }

    private static Dictionary<string, string> MakeHeaders(string contentType, SealedSendAuthorization? authorization)
    {
        var headers = new Dictionary<string, string> { ["content-type"] = contentType };
        if (authorization?.Header is { } header)
            headers.Add(header, authorization.Value!);
        return headers;
    }

    internal static JsonDocument ParseJson(ChatResponse response)
    {
        response.EnsureSuccess();
        return ParseJsonBody(response);
    }

    internal static JsonDocument ParseJsonBody(ChatResponse response)
    {
        string? contentType = response.Headers
            .FirstOrDefault(header => header.StartsWith("content-type:", StringComparison.OrdinalIgnoreCase));
        if (contentType is null || !contentType.AsSpan("content-type:".Length).Trim().SequenceEqual("application/json"))
            throw new InvalidDataException("Expected application/json in the content-type header.");
        if (response.Body is not { } body)
            throw new InvalidDataException("Missing JSON response body.");
        try
        {
            return JsonDocument.Parse(body);
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Invalid JSON response body.", error);
        }
    }
}
