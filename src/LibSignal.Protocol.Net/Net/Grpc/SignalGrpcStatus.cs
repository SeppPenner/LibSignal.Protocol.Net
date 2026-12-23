// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs status handling and rust/net/grpc/proto/google/rpc/{status,error_details}.proto (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;

namespace LibSignal.Net;

internal static class SignalGrpcStatus
{
    private const string SignalDomain = "grpc.chat.signal.org";

    internal static SignalGrpcException? GetError(HttpResponseMessage response)
    {
        string? value = FirstHeader(response, "grpc-status");
        int status = value is null ? FromHttp((int)response.StatusCode) :
            int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) && parsed is >= 0 and <= 16
                ? parsed : 2;
        if (status == 0)
            return null;

        var (reason, delay, details) = ReadDetails(FirstHeader(response, "grpc-status-details-bin"));
        if (reason is not null)
        {
            return reason switch
            {
                "UPGRADE_REQUIRED" or "INVALID_CREDENTIALS" =>
                    new SignalGrpcException(status, ChatFailureKind.ConnectionInvalidated, reason: reason, details: details),
                "RESOURCE_EXHAUSTED" or "UNAVAILABLE" when delay is not null =>
                    new SignalGrpcException(status, ChatFailureKind.RetryLater, delay, reason, details),
                "RESOURCE_EXHAUSTED" or "UNAVAILABLE" =>
                    new SignalGrpcException(status, ChatFailureKind.ServerSideError, reason: reason, details: details),
                _ => new SignalGrpcException(status, ChatFailureKind.Unexpected, reason: reason, details: details),
            };
        }

        return status switch
        {
            4 => new SignalGrpcException(status, ChatFailureKind.Timeout),
            14 => new SignalGrpcException(status, ChatFailureKind.Closed),
            8 when uint.TryParse(FirstHeader(response, "retry-after"), NumberStyles.None,
                CultureInfo.InvariantCulture, out uint seconds) => new SignalGrpcException(status, ChatFailureKind.RetryLater, seconds),
            _ => new SignalGrpcException(status, ChatFailureKind.Transport),
        };
    }

    private static int FromHttp(int status) => status switch
    {
        400 => 13,
        401 => 16,
        403 => 7,
        404 => 12,
        429 or 502 or 503 or 504 => 14,
        _ => 2,
    };

    private static string? FirstHeader(HttpResponseMessage response, string name) =>
        response.TrailingHeaders.TryGetValues(name, out var trailer) ? trailer.FirstOrDefault() :
        response.Headers.TryGetValues(name, out var header) ? header.FirstOrDefault() : null;

    private static (string? Reason, uint? Delay, IReadOnlyList<Any>? Details) ReadDetails(string? encoded)
    {
        if (string.IsNullOrEmpty(encoded))
            return default;

        string? reason = null;
        uint? delay = null;
        bool haveRetryInfo = false;
        var messages = new List<Any>();
        try
        {
            int padding = (4 - encoded.Length % 4) % 4;
            using var input = new CodedInputStream(Convert.FromBase64String(encoded + new string('=', padding)));
            uint tag;
            while ((tag = input.ReadTag()) != 0)
            {
                if (tag == 26)
                {
                    var detail = new Any();
                    input.ReadMessage(detail);
                    messages.Add(detail);
                }
                else
                {
                    input.SkipLastField();
                }
            }
        }
        catch (Exception error) when (error is FormatException or InvalidProtocolBufferException)
        {
            return default;
        }

        foreach (Any message in messages)
        {
            if (reason is null && IsType(message, "google.rpc.ErrorInfo"))
                reason = ReadReason(message.Value);
            if (!haveRetryInfo && IsType(message, "google.rpc.RetryInfo") && TryReadDelay(message.Value, out delay))
                haveRetryInfo = true;
        }
        return (reason, delay, messages);
    }

    internal static bool IsType(Any detail, string name) =>
        detail.TypeUrl == "/" + name || detail.TypeUrl == "type.googleapis.com/" + name;

    private static string? ReadReason(ByteString bytes)
    {
        string reason = "";
        string? domain = null;
        try
        {
            using CodedInputStream input = bytes.CreateCodedInput();
            uint tag;
            while ((tag = input.ReadTag()) != 0)
            {
                switch (tag)
                {
                    case 10:
                        reason = input.ReadString();
                        break;
                    case 18:
                        domain = input.ReadString();
                        break;
                    default:
                        input.SkipLastField();
                        break;
                }
            }
        }
        catch (InvalidProtocolBufferException)
        {
            return null;
        }
        return domain == SignalDomain ? reason : null;
    }

    private static bool TryReadDelay(ByteString bytes, out uint? delay)
    {
        delay = null;
        try
        {
            using CodedInputStream input = bytes.CreateCodedInput();
            Duration? duration = null;
            uint tag;
            while ((tag = input.ReadTag()) != 0)
            {
                if (tag == 10)
                {
                    duration ??= new Duration();
                    input.ReadMessage(duration);
                }
                else
                {
                    input.SkipLastField();
                }
            }

            if (duration is not null)
            {
                long seconds = Math.Clamp(duration.Seconds, (long)int.MinValue, (long)uint.MaxValue);
                int wholeNanos = duration.Nanos / 1_000_000_000;
                int roundUp = duration.Nanos > 0 && duration.Nanos % 1_000_000_000 != 0 ? 1 : 0;
                delay = (uint)Math.Clamp(seconds + wholeNanos + roundUp, 0, uint.MaxValue);
            }
            return true;
        }
        catch (InvalidProtocolBufferException)
        {
            return false;
        }
    }
}
