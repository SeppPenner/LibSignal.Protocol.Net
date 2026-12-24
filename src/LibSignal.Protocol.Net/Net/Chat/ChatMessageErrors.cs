// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/messages.rs, rust/net/chat/src/ws/messages.rs and rust/net/chat/src/grpc/messages.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using LibSignal.Core;
using Messages = LibSignal.Net.Grpc.Messages;

namespace LibSignal.Net;

/// <summary>The missing, extra and stale devices reported for one destination.</summary>
/// <param name="Account">The destination account or phone number identifier.</param>
/// <param name="Missing">Devices for which the request did not include a message.</param>
/// <param name="Extra">Devices that are no longer associated with the account.</param>
/// <param name="Stale">Devices whose registration IDs changed.</param>
public sealed record ChatDeviceMismatch(ServiceId Account, IReadOnlyList<DeviceId> Missing, IReadOnlyList<DeviceId> Extra,
    IReadOnlyList<DeviceId> Stale);

/// <summary>One or more message destinations had a different device list or registration state.</summary>
public sealed class ChatDeviceMismatchException : IOException
{
    internal ChatDeviceMismatchException(IReadOnlyList<ChatDeviceMismatch> accounts)
        : base("The destination device list or registration state changed.") => Accounts = accounts;

    /// <summary>The mismatch details reported by the service.</summary>
    public IReadOnlyList<ChatDeviceMismatch> Accounts { get; }
}

/// <summary>The server requested a challenge before accepting additional messages.</summary>
public sealed class ChatChallengeException : IOException
{
    internal ChatChallengeException(Messages.ChallengeRequired challenge)
        : base("The chat service requires a challenge before accepting more messages.") => Challenge = challenge;

    /// <summary>The challenge token, options and retry delay returned by the service.</summary>
    public Messages.ChallengeRequired Challenge { get; }

    /// <summary>The failure classification used by the Signal chat API.</summary>
    public ChatFailureKind Kind => ChatFailureKind.Challenge;
}

public sealed partial class ChatConnection
{
    internal static ChatChallengeException? ReadRateLimitChallenge(ChatResponse response)
    {
        try
        {
            using JsonDocument document = ParseJsonBody(response);
            JsonElement body = document.RootElement;
            if (body.ValueKind != JsonValueKind.Object || !body.TryGetProperty("token", out var token) ||
                token.ValueKind != JsonValueKind.String || !body.TryGetProperty("options", out var options) ||
                options.ValueKind != JsonValueKind.Array)
                return null;
            var challenge = new Messages.ChallengeRequired { Token = token.GetString()! };
            foreach (JsonElement option in options.EnumerateArray())
            {
                if (option.ValueKind != JsonValueKind.String)
                    return null;
                var type = option.GetString() switch
                {
                    "captcha" => Messages.ChallengeRequired.Types.ChallengeType.Captcha,
                    "pushChallenge" => Messages.ChallengeRequired.Types.ChallengeType.PushChallenge,
                    _ => Messages.ChallengeRequired.Types.ChallengeType.Unspecified,
                };
                if (type == Messages.ChallengeRequired.Types.ChallengeType.Unspecified)
                    return null;
                challenge.ChallengeOptions.Add(type);
            }
            if (ReadNumericHeader(response.Headers, "retry-after") is { } delay && delay <= uint.MaxValue)
                challenge.RetryAfterSeconds = delay;
            return new ChatChallengeException(challenge);
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    internal static ChatChallengeException ReadRateLimitChallenge(Messages.ChallengeRequired challenge)
    {
        if (challenge.ChallengeOptions.Any(option => option is not (Messages.ChallengeRequired.Types.ChallengeType.Captcha or
            Messages.ChallengeRequired.Types.ChallengeType.PushChallenge)) ||
            challenge.HasRetryAfterSeconds && challenge.RetryAfterSeconds > uint.MaxValue)
            throw new InvalidDataException("Invalid rate limit challenge.");
        return new ChatChallengeException(challenge);
    }

    private static ChatDeviceMismatchException ReadMismatch(ChatResponse response, ServiceId? destination)
    {
        using var document = ParseJsonBody(response);
        JsonElement element = document.RootElement;
        try
        {
            if (destination is { } account)
                return new ChatDeviceMismatchException([DeviceMismatch(account, element)]);
            var mismatches = element.EnumerateArray().Select(entry =>
                DeviceMismatch(ServiceId.Parse(entry.GetProperty("uuid").GetString() ?? "") ??
                    throw new InvalidDataException("A mismatch entry contains an invalid service identifier."),
                    entry.GetProperty("devices"))).ToArray();
            if (mismatches.Length == 0)
                throw new InvalidDataException("The mismatch response did not contain any destinations.");
            return new ChatDeviceMismatchException(mismatches);
        }
        catch (Exception error) when (error is InvalidOperationException or FormatException or KeyNotFoundException)
        {
            throw new InvalidDataException("Invalid device mismatch JSON.", error);
        }
    }

    private static ChatDeviceMismatch DeviceMismatch(ServiceId account, JsonElement devices) =>
        DeviceMismatch(account, ReadDevices(devices, "missingDevices"), ReadDevices(devices, "extraDevices"), ReadDevices(devices, "staleDevices"));

    private static IEnumerable<uint> ReadDevices(JsonElement devices, string name) =>
        devices.TryGetProperty(name, out JsonElement list)
            ? list.EnumerateArray().Select(value => value.GetUInt32())
            : [];

    private static ChatDeviceMismatch DeviceMismatch(Messages.MismatchedDevices devices) =>
        DeviceMismatch(ParseGrpcServiceId(devices.ServiceIdentifier), devices.MissingDevices, devices.ExtraDevices, devices.StaleDevices);

    private static ChatDeviceMismatch DeviceMismatch(ServiceId account, IEnumerable<uint> missing, IEnumerable<uint> extra,
        IEnumerable<uint> stale)
    {
        var mismatch = new ChatDeviceMismatch(account, ReadDeviceIds(missing), ReadDeviceIds(extra), ReadDeviceIds(stale));
        if (mismatch.Missing.Count + mismatch.Extra.Count + mismatch.Stale.Count == 0)
            throw new InvalidDataException("The mismatch response did not contain any devices.");
        return mismatch;
    }

    private static IReadOnlyList<DeviceId> ReadDeviceIds(IEnumerable<uint> ids) => Array.AsReadOnly(ids.Select(id =>
        id is >= 1 and <= 127 ? new DeviceId((int)id) : throw new InvalidDataException("Invalid device ID in the mismatch response."))
        .ToArray());
}
