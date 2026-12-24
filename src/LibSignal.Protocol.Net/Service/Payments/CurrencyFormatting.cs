// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/payments/{Currency,Formatter,FormatterOptions}.java
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Globalization;

namespace LibSignal.Service.Payments;

/// <summary>Controls display of a payment amount.</summary>
/// <param name="Culture">The display culture, or the current culture when omitted.</param>
/// <param name="AlwaysPositive">Shows the absolute value.</param>
/// <param name="AlwaysPrefixWithSign">Prefixes positive MobileCoin values with a plus sign.</param>
/// <param name="WithSpaceBeforeUnit">Separates the MobileCoin code from the amount.</param>
/// <param name="WithUnit">Includes the currency symbol or code.</param>
/// <param name="MaximumFractionDigits">The maximum number of displayed fractional digits.</param>
public sealed record CurrencyFormatOptions(CultureInfo? Culture = null, bool AlwaysPositive = false,
    bool AlwaysPrefixWithSign = false, bool WithSpaceBeforeUnit = true, bool WithUnit = true,
    int MaximumFractionDigits = int.MaxValue);

/// <summary>Formats fiat amounts with the currency precision and the selected display culture.</summary>
public static class CurrencyFormatting
{
    /// <summary>Formats a fiat amount using the symbol and minor-unit precision of the supplied currency culture.</summary>
    public static string FormatFiat(decimal amount, CultureInfo currencyCulture, CurrencyFormatOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(currencyCulture);
        options ??= new();
        var format = (NumberFormatInfo)(options.Culture ?? CultureInfo.CurrentCulture).NumberFormat.Clone();
        NumberFormatInfo currency = currencyCulture.NumberFormat;
        int digits = Math.Clamp(options.MaximumFractionDigits, 0, currency.CurrencyDecimalDigits);
        format.CurrencySymbol = currency.CurrencySymbol;
        format.CurrencyDecimalDigits = digits;
        format.NumberDecimalDigits = digits;
        decimal value = options.AlwaysPositive ? Math.Abs(amount) : amount;
        return decimal.Round(value, Math.Min(digits, 28), MidpointRounding.ToEven).ToString(options.WithUnit ? "C" : "N", format);
    }
}
