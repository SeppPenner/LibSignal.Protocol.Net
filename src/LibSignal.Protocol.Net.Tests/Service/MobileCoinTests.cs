// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/payments/{MoneyTest_MobileCoin,
// MoneyTest_MobileCoin_add,MoneyTest_MobileCoin_subtract,MoneyTest_MobileCoin_sum,MoneyTest_MobileCoin_comparators,
// MobileCoinFormatterTest,FiatFormatterTest}.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Globalization;
using System.Linq;
using System.Numerics;
using LibSignal.Service.Payments;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks exact MobileCoin values, arithmetic, storage encoding and formatting.</summary>
[TestClass]
public sealed class MobileCoinTests
{
    private static readonly CultureInfo Us = CultureInfo.GetCultureInfo("en-US");

    /// <summary>Checks signed arithmetic in both operand positions and on fractional values.</summary>
    [TestMethod]
    [DataRow("0", "0", "0", "0")]
    [DataRow("0", "1", "1", "-1")]
    [DataRow("1", "0", "1", "1")]
    [DataRow("1", "1", "2", "0")]
    [DataRow("1", "2.2", "3.2", "-1.2")]
    [DataRow("2.2", "1", "3.2", "1.2")]
    [DataRow("-5.2", "1", "-4.2", "-6.2")]
    [DataRow("1", "-5.2", "-4.2", "6.2")]
    public void AddsAndSubtracts(string left, string right, string sum, string difference)
    {
        MobileCoin a = MobileCoin.ParseAmount(left);
        MobileCoin b = MobileCoin.ParseAmount(right);
        Assert.AreEqual(MobileCoin.ParseAmount(sum), a + b);
        Assert.AreEqual(MobileCoin.ParseAmount(difference), a - b);
    }

    /// <summary>Checks empty, single, positive and mixed sign sums.</summary>
    [TestMethod]
    [DataRow("", "0")]
    [DataRow("1", "1")]
    [DataRow("1,2", "3")]
    [DataRow("1,-2", "-1")]
    public void Sums(string amounts, string expected) =>
        Assert.AreEqual(MobileCoin.ParseAmount(expected),
            MobileCoin.Sum(amounts.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(MobileCoin.ParseAmount)));

    /// <summary>Checks both sort directions and comparisons for equal and signed amounts.</summary>
    [TestMethod]
    public void SortsAndCompares()
    {
        MobileCoin one = MobileCoin.FromAmount(1);
        MobileCoin two = MobileCoin.FromAmount(2);
        CollectionAssert.AreEqual(new[] { one, two }, new[] { two, one }.Order().ToArray());
        CollectionAssert.AreEqual(new[] { two, one }, new[] { one, two }.OrderDescending().ToArray());
        Assert.IsTrue(two > one);
        Assert.IsTrue(-one > -two);
        Assert.IsFalse(two > MobileCoin.FromAmount(2));
        Assert.IsFalse(one > two);
        Assert.IsTrue(one < two);
        Assert.IsTrue(-two < -one);
        Assert.IsFalse(two < MobileCoin.FromAmount(2));
        Assert.IsFalse(two < one);
    }

    /// <summary>Checks signs, equality, negation, absolute value and the currency descriptor.</summary>
    [TestMethod]
    public void SignsAndCurrency()
    {
        MobileCoin zero = MobileCoin.FromAmount(0);
        MobileCoin positive = MobileCoin.FromAmount(1);
        MobileCoin negative = MobileCoin.FromAmount(-1);
        Assert.AreEqual(MobileCoin.Zero, zero);
        Assert.IsFalse(zero.IsPositive);
        Assert.IsFalse(zero.IsNegative);
        Assert.IsTrue(positive.IsPositive);
        Assert.IsFalse(positive.IsNegative);
        Assert.IsTrue(negative.IsNegative);
        Assert.IsFalse(negative.IsPositive);
        Assert.AreEqual(positive, negative.Abs());
        Assert.AreEqual(positive, positive.Abs());
        Assert.AreEqual(zero, zero.Abs());
        Assert.AreEqual(negative, -positive);
        MobileCoin anotherOne = MobileCoin.FromAmount(1);
        MobileCoin ten = MobileCoin.FromAmount(10);
        Assert.AreEqual(positive, anotherOne);
        Assert.AreEqual(positive.GetHashCode(), anotherOne.GetHashCode());
        Assert.AreNotEqual(positive, ten);
        Assert.AreNotEqual(positive.GetHashCode(), ten.GetHashCode());
        Assert.AreEqual("MOB", MobileCoin.CurrencyCode);
        Assert.AreEqual(12, MobileCoin.Precision);
    }

    /// <summary>Checks canonical plain decimals and their exact round trip through the storage encoding.</summary>
    [TestMethod]
    [DataRow("1", "1")]
    [DataRow("10", "10")]
    [DataRow("1000", "1000")]
    [DataRow("0.001", "0.001")]
    [DataRow("1.00001", "1.00001")]
    [DataRow("1234.5", "1234.5")]
    [DataRow("1234.50", "1234.5")]
    [DataRow("1234567.890987654321", "1234567.890987654321")]
    [DataRow("-1234567.890987654321", "-1234567.890987654321")]
    [DataRow("-1000.32456", "-1000.32456")]
    [DataRow("-123.6323", "-123.6323")]
    public void PlainDecimalAndStoredEncoding(string input, string canonical)
    {
        MobileCoin amount = MobileCoin.ParseAmount(input);
        Assert.AreEqual(canonical, amount.ToAmountString());
        MobileCoin decoded = MobileCoin.ParseAmount(canonical);
        Assert.AreEqual(amount, decoded);
        Assert.AreEqual(canonical, decoded.ToAmountString());
        Assert.AreEqual(amount, MobileCoin.Parse(amount.Serialize()));
        Assert.AreEqual(amount.Serialize(), amount.ToString());
    }

    /// <summary>Checks signed picomob serialization, unsigned limits and conversion from integers.</summary>
    [TestMethod]
    public void PicomobEncodingAndUInt64Limits()
    {
        Assert.AreEqual("MOB:-1000324560000000", MobileCoin.FromAmount(-1000.32456m).Serialize());
        Assert.AreEqual("MOB:-1000324560000000", MobileCoin.FromAmount(-1000.32456m).ToString());
        Assert.AreEqual("-1000.32456", MobileCoin.FromAmount(-1000.32456m).ToAmountString());
        Assert.AreEqual(MobileCoin.Zero, MobileCoin.Parse("MOB:0000000000000000"));
        Assert.AreEqual(MobileCoin.Zero, new MobileCoin(BigInteger.Zero));
        Assert.AreEqual(new MobileCoin(352324325232123456), MobileCoin.FromAmount(352324.325232123456m));
        Assert.AreEqual(new BigInteger(21324325232000000), MobileCoin.FromAmount(21324.325232m).PicoMob);
        Assert.AreEqual("1234567.890987654321", new MobileCoin(1234567890987654321UL).ToAmountString());
        Assert.AreEqual(1234567890987654321UL, new MobileCoin(1234567890987654321UL).ToUInt64());
        Assert.AreEqual("10376293.541461622784", new MobileCoin(0x9000000000000000UL).ToAmountString());
        Assert.AreEqual(0x9000000000000000UL, new MobileCoin(0x9000000000000000UL).ToUInt64());
        Assert.AreEqual("MOB:18446744073709551615", MobileCoin.MaxValue.Serialize());
        Assert.AreEqual("18446744073709551615", new MobileCoin(ulong.MaxValue).PicoMob.ToString(CultureInfo.InvariantCulture));
        Assert.AreEqual(ulong.MaxValue, MobileCoin.MaxValue.ToUInt64());
        var over = MobileCoin.ParseAmount("18446744.073709551616");
        Assert.AreEqual("MOB:18446744073709551616", over.Serialize());
        Assert.AreEqual("18446744073709551616", over.PicoMob.ToString(CultureInfo.InvariantCulture));
        Assert.ThrowsExactly<OverflowException>(() => over.ToUInt64());
        Assert.ThrowsExactly<OverflowException>(() => MobileCoin.FromAmount(-1).ToUInt64());
    }

    /// <summary>Rejects malformed stored amounts.</summary>
    [TestMethod]
    [DataRow("")]
    [DataRow(null)]
    [DataRow("XYZ:123")]
    [DataRow("MOB")]
    [DataRow("MOB:1:2")]
    public void RejectsStoredAmount(string? value) => Assert.ThrowsExactly<FormatException>(() => MobileCoin.Parse(value));

    /// <summary>Rejects a fractional picomob with either sign.</summary>
    [TestMethod]
    [DataRow("10376293.0000000000001")]
    [DataRow("-10376293.0000000000001")]
    public void RejectsPrecisionLoss(string value) =>
        Assert.ThrowsExactly<ArithmeticException>(() => MobileCoin.FromAmount(decimal.Parse(value, CultureInfo.InvariantCulture)));

    /// <summary>Checks the upstream MobileCoin grouping, signs, options and rounding.</summary>
    [TestMethod]
    [DataRow("1", "default", "1 MOB")]
    [DataRow("-1000", "default", "-1,000 MOB")]
    [DataRow("-100", "absolute", "100 MOB")]
    [DataRow("100", "no space", "100MOB")]
    [DataRow("100", "no unit", "100")]
    [DataRow("100", "sign", "+100 MOB")]
    [DataRow("1", "sign", "+1 MOB")]
    [DataRow("1.1234567", "4", "1.1235 MOB")]
    [DataRow("1.1234507", "5", "1.12345 MOB")]
    [DataRow("1.120003", "5", "1.12 MOB")]
    public void FormatsMobileCoin(string amount, string mode, string expected)
    {
        var options = new CurrencyFormatOptions(Us, AlwaysPositive: mode == "absolute", AlwaysPrefixWithSign: mode == "sign",
            WithSpaceBeforeUnit: mode != "no space", WithUnit: mode != "no unit",
            MaximumFractionDigits: int.TryParse(mode, out int precision) ? precision : int.MaxValue);
        Assert.AreEqual(expected, MobileCoin.ParseAmount(amount).Format(options));
    }

    /// <summary>Checks the upstream fiat symbols, grouping, absolute value and minor-unit digits.</summary>
    [TestMethod]
    [DataRow(100, false, true, "$100.00")]
    [DataRow(-100, true, true, "$100.00")]
    [DataRow(1000, false, true, "$1,000.00")]
    [DataRow(1, false, false, "1.00")]
    public void FormatsFiat(int amount, bool absolute, bool unit, string expected) =>
        Assert.AreEqual(expected, CurrencyFormatting.FormatFiat(amount, Us,
            new CurrencyFormatOptions(Us, AlwaysPositive: absolute, WithUnit: unit)));
}
