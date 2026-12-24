// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/websocket/DefaultResponseMapper.java,
// DefaultErrorMapper.java and LibSignalResponseExtension.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Text.Json;
using System.Text.Json.Serialization;
using Google.Protobuf;
using LibSignal.Net;

namespace LibSignal.Service;

internal static class ServiceResponseMapper
{
    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    internal static T ReadJson<T>(ReadOnlyMemory<byte>? body)
    {
        try
        {
            if (body is { } bytes)
            {
                T? value = JsonSerializer.Deserialize<T>(bytes.Span, JsonOptions);
                if (value is not null)
                    return value;
            }
        }
        catch (JsonException error)
        {
            throw new MalformedServiceResponseException("The service returned malformed JSON.", error);
        }

        throw new MalformedServiceResponseException("The service returned no JSON value.");
    }

    internal static T ReadProto<T>(ReadOnlyMemory<byte>? body, MessageParser<T> parser) where T : IMessage<T>
    {
        try
        {
            return body is { } bytes ? parser.ParseFrom(bytes.Span)
                : throw new MalformedServiceResponseException("The service returned no protobuf body.");
        }
        catch (InvalidProtocolBufferException error)
        {
            throw new MalformedServiceResponseException("The service returned malformed protobuf.", error);
        }
    }

    internal static ChatResponse EnsureStatus(ChatResponse response, params int[] expected)
    {
        if (expected.Length == 0 ? response.StatusCode is not (200 or 202 or 204)
            : !Array.Exists(expected, code => code == response.StatusCode))
            throw new ServiceStatusException(response);

        return response;
    }
}
