// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/payments/Money.java
// and the MobileCoin currency from Currency.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;

namespace LibSignal.Service.Payments;

/// <summary>A signed MobileCoin amount with exact picomob precision.</summary>
/// <param name="PicoMob">The signed count of picomob.</param>
public readonly record struct MobileCoin(BigInteger PicoMob) : IComparable<MobileCoin>
{
    /// <summary>The MobileCoin currency code.</summary>
    public const string CurrencyCode = "MOB";

    /// <summary>The number of digits after the decimal separator in one picomob.</summary>
    public const int Precision = 12;

    private static readonly BigInteger UnitsPerCoin = BigInteger.Pow(10, Precision);

    /// <summary>The zero amount.</summary>
    public static MobileCoin Zero => default;

    /// <summary>The largest amount representable as an unsigned 64-bit picomob count.</summary>
    public static MobileCoin MaxValue => new(ulong.MaxValue);

    /// <summary>Whether the amount is positive.</summary>
    public bool IsPositive => PicoMob.Sign > 0;

    /// <summary>Whether the amount is negative.</summary>
    public bool IsNegative => PicoMob.Sign < 0;

    /// <summary>Converts a decimal number of MobileCoin to an exact picomob count.</summary>
    public static MobileCoin FromAmount(decimal amount) => ParseAmount(amount.ToString(CultureInfo.InvariantCulture));

    /// <summary>Parses an invariant plain decimal MobileCoin amount such as a message backup payment amount.</summary>
    public static MobileCoin ParseAmount(string amount)
    {
        ArgumentNullException.ThrowIfNull(amount);
        ReadOnlySpan<char> digits = amount;
        bool negative = digits.StartsWith("-");
        if (negative || digits.StartsWith("+"))
            digits = digits[1..];

        int separator = digits.IndexOf('.');
        ReadOnlySpan<char> whole = separator < 0 ? digits : digits[..separator];
        ReadOnlySpan<char> fraction = separator < 0 ? [] : digits[(separator + 1)..];
        if (whole.IsEmpty && fraction.IsEmpty)
            throw new FormatException("Missing MobileCoin amount.");
        BigInteger units = whole.IsEmpty ? BigInteger.Zero : ParseDigits(whole);
        fraction = fraction.TrimEnd('0');
        BigInteger subunits = BigInteger.Zero;
        if (!fraction.IsEmpty)
        {
            if (fraction.ContainsAnyExceptInRange('0', '9'))
                throw new FormatException("Invalid digits in the MobileCoin amount.");
            if (fraction.Length > Precision)
                throw new ArithmeticException("The MobileCoin amount has a nonzero fraction of a picomob.");
            subunits = ParseDigits(fraction) * BigInteger.Pow(10, Precision - fraction.Length);
        }
        BigInteger total = units * UnitsPerCoin + subunits;
        return new MobileCoin(negative ? -total : total);
    }

    /// <summary>Parses the stored MOB currency code and signed picomob count.</summary>
    public static MobileCoin Parse(string? serialized)
    {
        if (serialized is null || !serialized.StartsWith(CurrencyCode + ":", StringComparison.Ordinal) ||
            !BigInteger.TryParse(serialized.AsSpan(CurrencyCode.Length + 1), NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture, out BigInteger amount))
            throw new FormatException("Expected a MOB currency code and a signed picomob count.");
        return new MobileCoin(amount);
    }

    /// <summary>Returns the stored currency code and the signed picomob count.</summary>
    public string Serialize() => CurrencyCode + ":" + PicoMob.ToString(CultureInfo.InvariantCulture);

    /// <summary>Returns a plain invariant decimal suitable for message backup payment amounts.</summary>
    public string ToAmountString()
    {
        BigInteger whole = BigInteger.DivRem(BigInteger.Abs(PicoMob), UnitsPerCoin, out BigInteger fraction);
        return (IsNegative ? "-" : "") + whole.ToString(CultureInfo.InvariantCulture) + FractionString(fraction, Precision, ".");
    }

    /// <summary>Converts to the unsigned MobileCoin transaction amount.</summary>
    /// <exception cref="OverflowException">The amount is negative or exceeds the transaction field.</exception>
    public ulong ToUInt64() => (ulong)PicoMob;

    /// <summary>Returns the magnitude of the amount.</summary>
    public MobileCoin Abs() => new(BigInteger.Abs(PicoMob));

    /// <summary>Adds a sequence of amounts without rounding or narrowing to a transaction field.</summary>
    public static MobileCoin Sum(IEnumerable<MobileCoin> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        BigInteger sum = BigInteger.Zero;
        foreach (MobileCoin value in values)
            sum += value.PicoMob;
        return new MobileCoin(sum);
    }

    /// <inheritdoc/>
    public int CompareTo(MobileCoin other) => PicoMob.CompareTo(other.PicoMob);

    /// <inheritdoc/>
    public override string ToString() => Serialize();

    /// <summary>Adds two amounts.</summary>
    public static MobileCoin operator +(MobileCoin left, MobileCoin right) => new(left.PicoMob + right.PicoMob);

    /// <summary>Subtracts the right amount from the left amount.</summary>
    public static MobileCoin operator -(MobileCoin left, MobileCoin right) => new(left.PicoMob - right.PicoMob);

    /// <summary>Reverses the sign of the amount.</summary>
    public static MobileCoin operator -(MobileCoin value) => new(-value.PicoMob);

    /// <summary>Checks whether the left amount is less than the right amount.</summary>
    public static bool operator <(MobileCoin left, MobileCoin right) => left.CompareTo(right) < 0;

    /// <summary>Checks whether the left amount is greater than the right amount.</summary>
    public static bool operator >(MobileCoin left, MobileCoin right) => left.CompareTo(right) > 0;

    /// <summary>Checks whether the left amount is less than or equal to the right amount.</summary>
    public static bool operator <=(MobileCoin left, MobileCoin right) => left.CompareTo(right) <= 0;

    /// <summary>Checks whether the left amount is greater than or equal to the right amount.</summary>
    public static bool operator >=(MobileCoin left, MobileCoin right) => left.CompareTo(right) >= 0;

    /// <summary>Formats the amount in the selected culture with the optional MOB unit.</summary>
    public string Format(CurrencyFormatOptions? options = null)
    {
        options ??= new();
        NumberFormatInfo culture = (options.Culture ?? CultureInfo.CurrentCulture).NumberFormat;
        int digits = Math.Clamp(options.MaximumFractionDigits, 0, Precision);
        BigInteger bucket = BigInteger.Pow(10, Precision - digits);
        BigInteger rounded = BigInteger.DivRem(BigInteger.Abs(PicoMob), bucket, out BigInteger remainder);
        if (remainder * 2 > bucket || (remainder * 2 == bucket && !rounded.IsEven))
            rounded++;

        BigInteger whole = BigInteger.DivRem(rounded, BigInteger.Pow(10, digits), out BigInteger fraction);
        string amount = whole.ToString("N0", culture) + FractionString(fraction, digits, culture.NumberDecimalSeparator);
        if (IsNegative && !options.AlwaysPositive)
            amount = culture.NegativeSign + amount;
        else if (!PicoMob.IsZero && options.AlwaysPrefixWithSign)
            amount = "+" + amount;
        if (options.WithUnit)
            amount += (options.WithSpaceBeforeUnit ? " " : "") + CurrencyCode;
        return amount;
    }

    private static BigInteger ParseDigits(ReadOnlySpan<char> digits) =>
        !digits.ContainsAnyExceptInRange('0', '9') &&
        BigInteger.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out BigInteger value)
            ? value
            : throw new FormatException("Invalid digits in the MobileCoin amount.");

    private static string FractionString(BigInteger fraction, int digits, string separator) =>
        fraction.IsZero ? "" : separator + fraction.ToString(CultureInfo.InvariantCulture).PadLeft(digits, '0').TrimEnd('0');
}
