// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/payments/PaymentsConstants.java
// (Signal-Android v8.40.2).

#nullable enable

namespace LibSignal.Service.Payments;

/// <summary>Sizes used by MobileCoin account recovery and balance display.</summary>
public static class PaymentsConstants
{
    /// <summary>The required payment recovery entropy length in bytes.</summary>
    public const int EntropyLength = 32;

    /// <summary>The number of words in a payment recovery phrase.</summary>
    public const int MnemonicLength = 24;

    /// <summary>The maximum fractional digits used for compact payment amounts.</summary>
    public const int ShortFractionLength = 4;
}
