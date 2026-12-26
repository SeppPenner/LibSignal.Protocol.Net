// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/logging.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Core;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks exact upstream redaction and diagnostic encoding outputs.</summary>
[TestClass]
public sealed class ChatDiagnosticsReferenceTests
{
    /// <summary>Masks the original UUID and retains the PNI prefix when the ID is typed.</summary>
    [TestMethod]
    public void OriginalRedactedUuid()
    {
        var id = new Guid("8c78cd2a-16ff-427d-83dc-1a5e36ce713d");
        const string expected = "********-****-****-****-*********13d";
        Assert.AreEqual(expected, ChatDiagnostics.RedactUuid(id));
        Assert.AreEqual(expected, ChatDiagnostics.RedactServiceId(new Aci(id).ToServiceId()));
        Assert.AreEqual("PNI:" + expected, ChatDiagnostics.RedactServiceId(new Pni(id).ToServiceId()));
    }

    /// <summary>Masks the three original numbers around the length cutoff.</summary>
    [TestMethod]
    [DataRow(1ul, "[short E164]")]
    [DataRow(12345ul, "[short E164]")]
    [DataRow(123456ul, "E164: [REDACTED]56")]
    public void OriginalRedactedPhone(ulong number, string expected) =>
        Assert.AreEqual(expected, ChatDiagnostics.RedactPhoneNumber(new E164(number)));

    /// <summary>Checks the four original hexadecimal inputs and skipped-character counts.</summary>
    [TestMethod]
    [DataRow("", "")]
    [DataRow("ab", "ab")]
    [DataRow("abcd", "[REDACTED_HEX: 1 skipped]bcd")]
    [DataRow("abcdef01", "[REDACTED_HEX: 5 skipped]f01")]
    public void OriginalRedactedHex(string text, string expected) => Assert.AreEqual(expected, ChatDiagnostics.RedactHex(text));

    /// <summary>Checks all eleven original base64 inputs with and without padding.</summary>
    [TestMethod]
    [DataRow("", "")]
    [DataRow("AA", "AA")]
    [DataRow("BB==", "BB==")]
    [DataRow("AAA", "[REDACTED_BASE64: 1 skipped]AA")]
    [DataRow("BBB=", "[REDACTED_BASE64: 1 skipped]BB=")]
    [DataRow("AAAA", "[REDACTED_BASE64: 2 skipped]AA")]
    [DataRow("AAAAAA", "[REDACTED_BASE64: 4 skipped]AA")]
    [DataRow("BBBBBB==", "[REDACTED_BASE64: 4 skipped]BB==")]
    [DataRow("AAAAAAA", "[REDACTED_BASE64: 5 skipped]AA")]
    [DataRow("BBBBBBB=", "[REDACTED_BASE64: 5 skipped]BB=")]
    [DataRow("AAAAAAAA", "[REDACTED_BASE64: 6 skipped]AA")]
    public void OriginalRedactedBase64(string text, string expected) => Assert.AreEqual(expected, ChatDiagnostics.RedactBase64(text));

    /// <summary>Quotes the original UTF-8 bytes and invalid UTF-8 in the public diagnostic formatter.</summary>
    [TestMethod]
    [DataRow("", "\"\"")]
    [DataRow("776f6f74", "\"woot\"")]
    [DataRow("ff", "\"ff\"")]
    [DataRow("8a8b8c8d", "\"8a8b8c8d\"")]
    public void OriginalPublicBytes(string bytes, string expected) =>
        Assert.AreEqual(expected, ChatDiagnostics.FormatPublicBytes(Convert.FromHexString(bytes)));

    /// <summary>Checks the original empty, one-byte and two-byte masked hexadecimal representations.</summary>
    [TestMethod]
    [DataRow("", "")]
    [DataRow("aa", "aa")]
    [DataRow("aabb", "[REDACTED_HEX: 1 skipped]abb")]
    public void OriginalRedactedBytes(string bytes, string expected) =>
        Assert.AreEqual(expected, ChatDiagnostics.RedactBytesAsHex(Convert.FromHexString(bytes)));
}
