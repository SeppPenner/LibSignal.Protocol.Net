// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using Google.Protobuf;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Checks each original avatar CDN prefix configuration, including an empty prefix list.</summary>
    [TestMethod]
    public void OriginalAvatarCdnConfiguration()
    {
        var empty = new AvatarCdnUrlValidation([]);
        Assert.IsFalse(empty.IsValid("https://cdn.signal.org/profiles/"));
        var mixed = new AvatarCdnUrlValidation(["http://localhost:1234/", "https://cdn.signal.org/profiles/"]);
        Assert.IsTrue(mixed.IsValid("http://localhost:1234/"));
        Assert.IsTrue(mixed.IsValid("https://cdn.signal.org/profiles/"));
        Assert.ThrowsExactly<ArgumentException>(() => _ = new AvatarCdnUrlValidation(["ftp://localhost:1234/"]));
        Assert.ThrowsExactly<ArgumentException>(() => _ = new AvatarCdnUrlValidation(["https://localhost:1234"]));
    }

    /// <summary>Checks every original accepted and rejected avatar URL.</summary>
    [TestMethod]
    [DataRow("https://cdn.signal.org/profiles/", true)]
    [DataRow("https://cdn.signal.org/profiles/asdf.png", true)]
    [DataRow("http://localhost:8080/profiles/asdf.png", true)]
    [DataRow("https://cdn.signal.org/profiles/../asdf.png", false)]
    [DataRow("https://cdn.signal.org/profiles/..", false)]
    [DataRow("https://cdn.signal.org/profiles/asdf.png/..", false)]
    [DataRow("https://example.com/test.png", false)]
    [DataRow("I am not a URL", false)]
    [DataRow("https://cdn.signal.org/profiles/img.\u21b5.png", false)]
    [DataRow("https://cdn.signal.org/profiles/img.\u0000.png", false)]
    public void OriginalAvatarCdnUrls(string url, bool accepted)
    {
        var validation = new AvatarCdnUrlValidation(["http://localhost:8080/profiles/", "https://cdn.signal.org/profiles/"]);
        Assert.AreEqual(accepted, validation.IsValid(url));
    }

    /// <summary>Sanitizes each original field at one byte beyond its maximum and reports the exact field and limits.</summary>
    [TestMethod]
    [DataRow(nameof(SignalProfile.GivenName))]
    [DataRow(nameof(SignalProfile.FamilyName))]
    [DataRow(nameof(SignalProfile.About))]
    [DataRow(nameof(SignalProfile.AboutEmoji))]
    [DataRow(nameof(SignalProfile.AvatarUrl))]
    [DataRow(nameof(SignalProfile.PaymentAddress))]
    public void OriginalOverlongProfileField(string field)
    {
        var maximum = MaximumProfile();
        var caseData = ProfileFieldCases(maximum).Single(test => test.Name == field);
        var issues = new List<string>();
        var cleaned = SignalProfileData.Sanitize(caseData.Extend(maximum), new AvatarCdnUrlValidation(["https://cdn.signal.org/"]), issues);
        CollectionAssert.AreEqual(new[] { OverlongProfileIssue(caseData.Name, caseData.Limit) }, issues);
        Assert.AreEqual(caseData.Clear(maximum), cleaned);
    }

    /// <summary>Sanitizes all original overlong fields together and reports six independent validation errors.</summary>
    [TestMethod]
    public void OriginalAllOverlongProfileFields()
    {
        var maximum = MaximumProfile();
        var cases = ProfileFieldCases(maximum);
        var profile = maximum;
        var expected = maximum;
        foreach (var test in cases)
        {
            profile = test.Extend(profile);
            expected = test.Clear(expected);
        }
        var issues = new List<string>();
        var cleaned = SignalProfileData.Sanitize(profile, new AvatarCdnUrlValidation(["https://cdn.signal.org/"]), issues);
        CollectionAssert.AreEquivalent(cases.Select(test => OverlongProfileIssue(test.Name, test.Limit)).ToArray(), issues);
        Assert.AreEqual(expected, cleaned);
    }

    /// <summary>Removes the original out-of-policy avatar URL and preserves all other profile fields.</summary>
    [TestMethod]
    public void OriginalInvalidProfileAvatarUrl()
    {
        var profile = MaximumProfile() with { AvatarUrl = "http://www.example.com/img.png" };
        var issues = new List<string>();
        var cleaned = SignalProfileData.Sanitize(profile, new AvatarCdnUrlValidation(["https://cdn.signal.org/"]), issues);
        CollectionAssert.AreEqual(new[] { "Invalid profile avatar URL." }, issues);
        Assert.AreEqual(profile with { AvatarUrl = null }, cleaned);
    }

    private static SignalProfile MaximumProfile()
    {
        const string cdn = "https://cdn.signal.org/";
        return new SignalProfile(new string('n', 128), new string('N', 128), new string('a', 512), new string('A', 32),
            cdn + new string('U', 128 - cdn.Length), true, ByteString.CopyFromUtf8(new string('p', 550)),
            ["honor", "shame", "badger", "verisimilitude"]);
    }

    private static string OverlongProfileIssue(string field, int limit) =>
        $"Profile field {field} was {limit + 1} bytes ({limit} is the maximum).";

    private static ProfileFieldCase[] ProfileFieldCases(SignalProfile maximum) =>
    [
        new(nameof(maximum.GivenName), 128, value => value with { GivenName = maximum.GivenName + "C" },
            value => value with { GivenName = "" }),
        new(nameof(maximum.FamilyName), 128, value => value with { FamilyName = maximum.FamilyName + "C" },
            value => value with { FamilyName = "" }),
        new(nameof(maximum.About), 512, value => value with { About = maximum.About + "C" },
            value => value with { About = "" }),
        new(nameof(maximum.AboutEmoji), 32, value => value with { AboutEmoji = maximum.AboutEmoji + "C" },
            value => value with { AboutEmoji = "" }),
        new(nameof(maximum.AvatarUrl), 128, value => value with { AvatarUrl = maximum.AvatarUrl + "C" },
            value => value with { AvatarUrl = null }),
        new(nameof(maximum.PaymentAddress), 550,
            value => value with { PaymentAddress = ByteString.CopyFromUtf8(new string('p', 550) + "C") },
            value => value with { PaymentAddress = null }),
    ];

    private sealed record ProfileFieldCase(string Name, int Limit, Func<SignalProfile, SignalProfile> Extend,
        Func<SignalProfile, SignalProfile> Clear);
}
