// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/NetworkResultUtil.kt
// and internal/push/ProofRequiredResponse.kt (Signal-Android v8.40.2).

#nullable enable

using System.Collections.Generic;
using System.Text.Json.Serialization;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service.Registration;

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
    ServerRejected,
    /// <summary>The HTTPS server reported the account's device limit.</summary>
    DeviceLimitExceeded,
    /// <summary>The HTTPS server reported an unmet request expectation.</summary>
    ExpectationFailed,
    /// <summary>The HTTPS server reported a registration lock.</summary>
    RegistrationLocked,
    /// <summary>The HTTPS server requires a newer client.</summary>
    ClientExpired
}

/// <summary>The proof challenge issued by the service.</summary>
/// <param name="Token">The opaque challenge token.</param>
/// <param name="Options">The permitted proof methods.</param>
public sealed record ProofRequiredResponse(string Token = "", IReadOnlyList<string>? Options = null)
{
    /// <summary>The supported proof options advertised by the server, with duplicate options removed.</summary>
    [JsonIgnore]
    public IReadOnlySet<ProofChallengeOption> RecognizedOptions
    {
        get
        {
            var recognized = new HashSet<ProofChallengeOption>();
            foreach (string option in Options ?? [])
            {
                if (option == "captcha")
                    recognized.Add(ProofChallengeOption.Captcha);
                else if (option == "pushChallenge")
                    recognized.Add(ProofChallengeOption.PushChallenge);
            }
            return recognized;
        }
    }
}

/// <summary>Ways the client can satisfy a message send proof challenge.</summary>
public enum ProofChallengeOption
{
    /// <summary>A CAPTCHA challenge.</summary>
    Captcha,
    /// <summary>A challenge sent to the client's push token.</summary>
    PushChallenge,
}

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

    /// <summary>The account device counts, when the device limit was exceeded.</summary>
    public DeviceLimit? DeviceLimit { get; private init; }

    /// <summary>The account lock details supplied by the REST service.</summary>
    public RegistrationLockDetails? RegistrationLock { get; private init; }

    internal static ServiceStatusException Create(ChatResponse response, ServiceId recipient, bool rest = false) => response.StatusCode switch
    {
        401 => new MessageStatusException(response, recipient, MessageSendFailure.Unauthorized),
        403 when rest => new MessageStatusException(response, recipient, MessageSendFailure.Unauthorized),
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
        411 when rest => new MessageStatusException(response, recipient, MessageSendFailure.DeviceLimitExceeded)
        {
            DeviceLimit = ServiceResponseMapper.ReadJson<DeviceLimit>(response.Body)
        },
        417 when rest => new MessageStatusException(response, recipient, MessageSendFailure.ExpectationFailed),
        423 when rest => new MessageStatusException(response, recipient, MessageSendFailure.RegistrationLocked)
        {
            RegistrationLock = ServiceResponseMapper.ReadJson<RegistrationLockDetails>(response.Body)
        },
        428 => new MessageStatusException(response, recipient, MessageSendFailure.ProofRequired)
        {
            ProofRequired = ServiceResponseMapper.ReadJson<ProofRequiredResponse>(response.Body)
        },
        508 => new MessageStatusException(response, recipient, MessageSendFailure.ServerRejected),
        499 when rest => new MessageStatusException(response, recipient, MessageSendFailure.ClientExpired),
        _ => new ServiceStatusException(response)
    };
}
