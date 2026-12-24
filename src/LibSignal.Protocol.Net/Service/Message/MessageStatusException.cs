// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/NetworkResultUtil.kt
// and internal/push/ProofRequiredResponse.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using LibSignal.Core;
using LibSignal.Net;

namespace LibSignal.Service.Message;

/// <summary>Reasons the service rejected a message to an individual account.</summary>
public enum MessageSendFailure
{
    /// <summary>The request's authorization was rejected.</summary>
    Unauthorized,
    /// <summary>The recipient is no longer registered.</summary>
    UnregisteredRecipient,
    /// <summary>The service needs a different set of recipient devices.</summary>
    MismatchedDevices,
    /// <summary>The listed devices need fresh sessions.</summary>
    StaleDevices,
    /// <summary>The service rate limited message sending.</summary>
    RateLimited,
    /// <summary>The sender must provide a proof before resending.</summary>
    ProofRequired,
    /// <summary>The server rejected the send.</summary>
    ServerRejected
}

/// <summary>The proof challenge issued by the service.</summary>
/// <param name="Token">The opaque challenge token.</param>
/// <param name="Options">The permitted proof methods.</param>
public sealed record ProofRequiredResponse(string Token = "", IReadOnlyList<string>? Options = null);

/// <summary>A message send failure with the affected recipient and any structured server data.</summary>
public sealed class MessageStatusException : ServiceStatusException
{
    private MessageStatusException(ChatResponse response, ServiceId recipient, MessageSendFailure failure) : base(response) =>
        (Recipient, Failure) = (recipient, failure);

    /// <summary>The account to which the message was addressed.</summary>
    public ServiceId Recipient { get; }

    /// <summary>The endpoint's failure category.</summary>
    public MessageSendFailure Failure { get; }

    /// <summary>The required device changes for a mismatched devices failure.</summary>
    public MismatchedDevices? MismatchedDevices { get; private init; }

    /// <summary>The devices with stale sessions.</summary>
    public StaleDeviceList? StaleDevices { get; private init; }

    /// <summary>The proof challenge supplied by the server.</summary>
    public ProofRequiredResponse? ProofRequired { get; private init; }

    internal static ServiceStatusException Create(ChatResponse response, ServiceId recipient) => response.StatusCode switch
    {
        401 => new MessageStatusException(response, recipient, MessageSendFailure.Unauthorized),
        404 => new MessageStatusException(response, recipient, MessageSendFailure.UnregisteredRecipient),
        409 => new MessageStatusException(response, recipient, MessageSendFailure.MismatchedDevices)
        {
            MismatchedDevices = ServiceResponseMapper.ReadJson<MismatchedDevices>(response.Body)
        },
        410 => new MessageStatusException(response, recipient, MessageSendFailure.StaleDevices)
        {
            StaleDevices = ServiceResponseMapper.ReadJson<StaleDeviceList>(response.Body)
        },
        413 or 429 => new MessageStatusException(response, recipient, MessageSendFailure.RateLimited),
        428 => new MessageStatusException(response, recipient, MessageSendFailure.ProofRequired)
        {
            ProofRequired = ServiceResponseMapper.ReadJson<ProofRequiredResponse>(response.Body)
        },
        508 => new MessageStatusException(response, recipient, MessageSendFailure.ServerRejected),
        _ => new ServiceStatusException(response)
    };
}
