// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/network/src/main/java/org/signal/network/pin/PinValidityChecker.kt
// and core/util-jvm/src/main/java/org/signal/core/util/PinString.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Globalization;

namespace LibSignal.Service.Svr;

/// <summary>Checks candidate PINs using the Android secure value recovery PIN policy.</summary>
public static class PinValidityChecker
{
    /// <summary>Checks whether the trimmed PIN is nonempty and avoids trivial numeric patterns.</summary>
    public static bool IsValid(string pin)
    {
        ArgumentNullException.ThrowIfNull(pin);
        var digits = pin.AsSpan().Trim();
        if (digits.IsEmpty)
            return false;

        int previous = CharUnicodeInfo.GetDecimalDigitValue(digits[0]);
        bool ascending = true;
        bool descending = true;
        bool repeated = true;
        foreach (char character in digits[1..])
        {
            int digit = CharUnicodeInfo.GetDecimalDigitValue(character);
            if (digit < 0 || previous < 0)
                return true;
            ascending &= digit == previous + 1;
            descending &= digit == previous - 1;
            repeated &= digit == previous;
            previous = digit;
        }
        return previous < 0 || !(ascending || descending || repeated);
    }
}
