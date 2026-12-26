// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/message/MessageApi.kt,
// SpamTokenMessage.kt and internal/push/OutgoingPushMessageList.kt, OutgoingPushMessage.kt,
// SendMessageResponse.kt, MismatchedDevices.kt, StaleDevices.kt, GroupMismatchedDevices.kt, GroupStaleDevices.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Message;

/// <summary>The result of sending a message to one account.</summary>
/// <param name="NeedsSync">Whether to send a transcript to linked devices.</param>
/// <param name="SentUnidentified">Whether the successful send used the anonymous socket.</param>
public sealed record SendMessageResponse(bool NeedsSync = false, [property: JsonIgnore] bool SentUnidentified = false);

/// <summary>The extra and missing devices returned in a 409 response.</summary>
/// <param name="MissingDevices">Devices missing from the requested fan-out.</param>
/// <param name="ExtraDevices">Devices that should be removed from the requested fan-out.</param>
public sealed record MismatchedDevices(IReadOnlyList<int>? MissingDevices = null, IReadOnlyList<int>? ExtraDevices = null)
{
    /// <summary>The missing devices, empty when the response omits them.</summary>
    public IReadOnlyList<int> MissingDevices { get; init; } = MissingDevices ?? [];

    /// <summary>The extra devices, empty when the response omits them.</summary>
    public IReadOnlyList<int> ExtraDevices { get; init; } = ExtraDevices ?? [];
}

/// <summary>The stale devices returned in a 410 response.</summary>
/// <param name="StaleDevices">Devices whose session registration identifiers are stale.</param>
public sealed record StaleDeviceList(IReadOnlyList<int>? StaleDevices = null)
{
    /// <summary>The stale devices, empty when the response omits them.</summary>
    public IReadOnlyList<int> StaleDevices { get; init; } = StaleDevices ?? [];
}

/// <summary>The mismatched devices for one group recipient.</summary>
/// <param name="Uuid">The recipient service identifier.</param>
/// <param name="Devices">The devices to add or remove.</param>
public sealed record GroupMismatchedDevices(string Uuid, MismatchedDevices Devices);

/// <summary>The stale devices for one group recipient.</summary>
/// <param name="Uuid">The recipient service identifier.</param>
/// <param name="Devices">The devices requiring refreshed sessions.</param>
public sealed record GroupStaleDevices(string Uuid, StaleDeviceList Devices);

/// <summary>Transports already encrypted service messages.</summary>
public interface IServiceMessageTransport
{
    /// <summary>Sends device ciphertexts, using the supplied fallback ciphertexts if sealed authorization is rejected.</summary>
    Task<SendMessageResponse> SendMessageAsync(ServiceId destination, ulong timestamp,
        IReadOnlyList<ChatDeviceMessage> messages, bool story, SealedSendAuthorization? authorization = null,
        IReadOnlyList<ChatDeviceMessage>? authenticatedFallback = null, bool online = false, bool urgent = true,
        CancellationToken cancellationToken = default);

    /// <summary>Sends one sealed envelope to multiple recipients and returns any unregistered recipients.</summary>
    Task<IReadOnlyList<ServiceId>> SendGroupMessageAsync(ReadOnlyMemory<byte> body, ulong timestamp,
        SealedSendAuthorization authorization, bool online = false, bool urgent = true,
        CancellationToken cancellationToken = default);
}

/// <summary>Sends encrypted individual and group messages or reports a received message as spam.</summary>
public sealed class MessageApi(SignalWebSocket authenticated, SignalWebSocket unauthenticated) : IServiceMessageTransport
{
    /// <inheritdoc/>
    public async Task<SendMessageResponse> SendMessageAsync(ServiceId destination, ulong timestamp,
        IReadOnlyList<ChatDeviceMessage> messages, bool story, SealedSendAuthorization? authorization = null,
        IReadOnlyList<ChatDeviceMessage>? authenticatedFallback = null, bool online = false, bool urgent = true,
        CancellationToken cancellationToken = default)
    {
        string path = $"/v1/messages/{destination}?story={PushServiceSocket.QueryBoolean(story)}";

        bool unidentified = authorization is not null;
        SignalWebSocket socket = unidentified ? unauthenticated : authenticated;
        ChatResponse response = await socket.SendJsonAsync(HttpMethod.Put, path, BuildBody(destination, timestamp, messages, online, urgent),
            authorization, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == 401 && unidentified && authenticatedFallback is not null)
        {
            unidentified = false;
            response = await authenticated.SendJsonAsync(HttpMethod.Put, path,
                BuildBody(destination, timestamp, authenticatedFallback, online, urgent), null,
                cancellationToken).ConfigureAwait(false);
        }
        if (response.StatusCode != 200)
            throw MessageStatusException.Create(response, destination);
        var result = ServiceResponseMapper.ReadJson<SendMessageResponse>(response.Body);
        return result with { SentUnidentified = unidentified };
    }

    internal static object BuildBody(ServiceId destination, ulong timestamp, IReadOnlyList<ChatDeviceMessage> messages,
        bool online, bool urgent) => new
        {
            destination = destination.ToString(),
            timestamp,
            online,
            urgent,
            messages = messages.Select(message => new
            {
                type = (int)message.Type,
                destinationDeviceId = message.DeviceId.Value,
                destinationRegistrationId = message.RegistrationId,
                content = Convert.ToBase64String(message.Content.Span)
            }).ToArray()
        };

    /// <inheritdoc/>
    public async Task<IReadOnlyList<ServiceId>> SendGroupMessageAsync(ReadOnlyMemory<byte> body, ulong timestamp,
        SealedSendAuthorization authorization, bool online = false, bool urgent = true,
        CancellationToken cancellationToken = default)
    {
        ChatConnection connection = await unauthenticated.GetChatConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await connection.SendMultiRecipientMessageAsync(body, timestamp, authorization, online, urgent,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reports a message and its sender to the spam service.</summary>
    public Task ReportSpamAsync(ServiceId sender, string serverGuid, string? reportingToken,
        CancellationToken cancellationToken = default) =>
        authenticated.SendJsonAsync(HttpMethod.Post, $"/v1/messages/report/{sender}/{Uri.EscapeDataString(serverGuid)}",
            new { token = reportingToken }, cancellationToken);
}
