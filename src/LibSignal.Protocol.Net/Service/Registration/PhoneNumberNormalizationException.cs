// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/push/exceptions/
// NonNormalizedPhoneNumberException.kt (Signal-Android v8.40.2).

#nullable enable

using LibSignal.Net;

namespace LibSignal.Service.Registration;

/// <summary>A verification session request was rejected with a server-supplied phone number correction.</summary>
public sealed class PhoneNumberNormalizationException : ServiceStatusException
{
    private PhoneNumberNormalizationException(ChatResponse response, string originalNumber, string normalizedNumber)
        : base(response) => (OriginalNumber, NormalizedNumber) = (originalNumber, normalizedNumber);

    /// <summary>The phone number reported in the rejected request.</summary>
    public string OriginalNumber { get; }

    /// <summary>The normalized phone number supplied by the service.</summary>
    public string NormalizedNumber { get; }

    internal static PhoneNumberNormalizationException? TryCreate(ChatResponse response) =>
        response.StatusCode == 400 && ServiceResponseMapper.TryReadJson<NumberPair>(response.Body)
            is { OriginalNumber: { } original, NormalizedNumber: { } normalized }
            ? new PhoneNumberNormalizationException(response, original, normalized)
            : null;

    private sealed record NumberPair(string? OriginalNumber, string? NormalizedNumber);
}
