// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles/profile_utils.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Reproduces the three upstream TupleHash vectors with the profile ETag domain.</summary>
    [TestMethod]
    [DataRow(0, "bwKpMcT0WpxvNw==")]
    [DataRow(1, "JN88ggYlJ+5Jsg==")]
    [DataRow(2, "hY2n/SF70MyUWg==")]
    public void OriginalProfileTupleHash(int arity, string expected)
    {
        ReadOnlyMemory<byte>[] parts = ["A"u8.ToArray(), "B"u8.ToArray()];
        CollectionAssert.AreEqual(Convert.FromBase64String(expected), SignalProfileData.ComputeEtagTuple(parts.AsSpan(0, arity)));
    }

    /// <summary>Chooses the smallest legacy field buckets at the original encoding boundaries.</summary>
    [TestMethod]
    [DataRow(0, 0, 81, 156)]
    [DataRow(53, 128, 81, 156)]
    [DataRow(54, 129, 285, 282)]
    [DataRow(128, 254, 285, 282)]
    [DataRow(128, 255, 285, 540)]
    [DataRow(128, 512, 285, 540)]
    public void OriginalProfileSizeBuckets(int name, int about, int nameLength, int aboutLength)
    {
        var profile = new SignalProfile(new string('n', name), About: new string('a', about), PhoneNumberSharing: false);
        var (request, _) = SignalProfileData.Encode(DecodeAci, new ProfileKey(DecodeKey), profile, null, null);
        Assert.HasCount(nameLength, request.V1Request.Name);
        Assert.HasCount(aboutLength, request.V1Request.About);
        Assert.HasCount(60, request.V1Request.AboutEmoji);
        Assert.HasCount(29, request.V1Request.PhoneNumberSharing);
        Assert.HasCount(32, request.Version);
        Assert.HasCount(97, request.Commitment);
        Assert.IsEmpty(request.ExpectedCurrentDataHash);
        Assert.IsEmpty(request.ExpectedCurrentVersion);
        Assert.IsEmpty(request.PaymentAddress);
        Assert.IsTrue(request.Data.Length is > 0 and <= 1486);
    }

    /// <summary>Confirms both wire versions preserve all fields on the original four profile inputs.</summary>
    [TestMethod]
    [DataRow("maximum")]
    [DataRow("short")]
    [DataRow("empty")]
    [DataRow("alternate CDN")]
    public void OriginalProfileRoundTrip(string kind)
    {
        var aci = new Aci(Guid.Parse("02020202-0202-0202-0202-020202020202"));
        var key = new ProfileKey(Enumerable.Repeat((byte)3, 32).ToArray());
        var profile = kind switch
        {
            "maximum" => new SignalProfile(new string('n', 128), new string('N', 128), new string('a', 512), new string('A', 32),
                AvatarCdn + new string('U', 128 - AvatarCdn.Length), true, ByteString.CopyFrom(Enumerable.Repeat((byte)'p', 550).ToArray()),
                ["honor", "shame", "badger", "verisimilitude"]),
            "short" => new SignalProfile(GivenName: "x", PhoneNumberSharing: false, BadgeIds: []),
            "alternate CDN" => new SignalProfile(AvatarUrl: "https://cdn1.signal.org/abcd", PhoneNumberSharing: false, BadgeIds: []),
            _ => new SignalProfile(PhoneNumberSharing: false, BadgeIds: []),
        };
        ByteString expectedHash = ByteString.CopyFrom(Enumerable.Repeat((byte)0xab, 32).ToArray());
        var version = key.GetVersion(aci);
        var (request, uploadedHash) = SignalProfileData.Encode(aci, key, profile, expectedHash, version);
        ByteString encodedVersion = ByteString.CopyFrom(version.Bytes);
        Assert.AreEqual(expectedHash, request.ExpectedCurrentDataHash);
        Assert.IsTrue(encodedVersion.Equals(request.ExpectedCurrentVersion));
        Assert.AreEqual(encodedVersion, request.Version);
        Assert.AreEqual(ByteString.CopyFrom(key.GetCommitment(aci).Serialize()), request.Commitment);
        Assert.IsTrue(uploadedHash.Span.SequenceEqual(SHA256.HashData(request.Data.Span)));
        Assert.IsTrue(request.Data.Length <= 1486);
        Assert.AreEqual(kind == "maximum" ? 582 : 0, request.PaymentAddress.Length);
        Assert.AreEqual(kind == "maximum" ? 285 : 81, request.V1Request.Name.Length);
        Assert.AreEqual(kind == "maximum" ? 540 : 156, request.V1Request.About.Length);
        Assert.AreEqual(60, request.V1Request.AboutEmoji.Length);
        Assert.AreEqual(29, request.V1Request.PhoneNumberSharing.Length);
        Assert.AreEqual(profile.AvatarUrl is null ? Profile.SetProfileV1Request.Types.AvatarChange.Clear :
            Profile.SetProfileV1Request.Types.AvatarChange.Unchanged, request.V1Request.AvatarChange);

        var account = new Profile.AccountInfo
        {
            IdentityKey = ProfileFixturePublicKey("589272d43dae4be884d85842bf6d77020ea644ef8bc347f84796c77c584640b5"),
            UnidentifiedAccessKeyFingerprint = ByteString.CopyFrom(Enumerable.Repeat((byte)4, 32).ToArray()),
            UnrestrictedUnidentifiedAccess = kind == "maximum",
            BadgeIds = { request.BadgeIds },
        };
        var v2Result = new Profile.ProfileResult { Data = request.Data, AccountInfo = account, PaymentAddress = request.PaymentAddress };
        v2Result.Etag = ByteString.CopyFrom(SignalProfileData.ComputeEtag(v2Result));
        var legacy = LegacyProfile(request);
        legacy.AccountInfo = account;
        legacy.AvatarUrl = profile.AvatarUrl ?? "";
        var v2 = SignalProfileData.Decode(aci, key, v2Result, AvatarUrls);
        var v1 = SignalProfileData.Decode(key, legacy, AvatarUrls);
        foreach (var resolved in new[] { v1, v2 })
        {
            Assert.AreEqual(profile with { BadgeIds = null }, resolved.Profile with { BadgeIds = null });
            CollectionAssert.AreEqual(profile.BadgeIds!.ToArray(), resolved.Profile.BadgeIds!.ToArray());
            Assert.AreEqual(account.IdentityKey, ByteString.CopyFrom(resolved.IdentityKey.Serialize()));
            Assert.AreEqual(account.UnidentifiedAccessKeyFingerprint, resolved.UnidentifiedAccessKeyFingerprint);
            Assert.AreEqual(account.UnrestrictedUnidentifiedAccess, resolved.UnrestrictedUnidentifiedAccess);
        }
        Assert.AreEqual(v2Result.Etag, v2.Etag);
        Assert.AreEqual(uploadedHash, v2.V2DataHash);
        Assert.IsNull(v1.Etag);
        Assert.IsNull(v1.V2DataHash);
    }

    /// <summary>Decodes the original profile generated by the Android v1 cipher.</summary>
    [TestMethod]
    public void OriginalAndroidProfileV1()
    {
        var account = new Profile.AccountInfo
        {
            IdentityKey = ProfileFixturePublicKey("26615791d5da964d713c8fa0535c38aa864a3a70258d6f0e08470cff8356c394"),
            UnidentifiedAccessKeyFingerprint = ByteString.CopyFrom(Enumerable.Repeat((byte)64, 32).ToArray()),
        };
        var result = new Profile.LegacyProfileResult
        {
            Name = ByteString.FromBase64("2ju1ucPeoYjCi2dS3LNgiBtVWDDUNpYecpMSFzutCYG0NRulOR03pRRIJV/bEHg2Id/EmDPn5AzDtj3TwkyqKc7Pyb" +
                "aGtWf0Cc7rEIG7S93D"),
            About = ByteString.FromBase64("ZnqlcqecDXuebipj80dmVZA/byNiJocUCtyeYaidmEwue9/HDa7iQzKw+YR0A9xM1XFYSkKhcicRGFlMDDfcDEQnQ3" +
                "H+mfzYnmN6i5zYyQJtwXWul5m1IuuNvTiQ5U5BwbkdcyVgEKcbyETwrdQUFPbkpIyjgarf0ykr42ijJCRs7bauV8WW" +
                "UwYvv+DbtWK9xQ1acJBWoZ80JEvg"),
            AboutEmoji = ByteString.FromBase64("rdtKzEEFKMLpJAxXj/6MhRdyPLwVUy3lsMZVhxW4nF0oAOIF4h42ZdVl7ikINEuUhZIzO5w19lCELR40"),
            PhoneNumberSharing = ByteString.FromBase64("NWQoEO2KjN7Etux9ZaiUWZ8ZXP11Bsej93BC204="),
            PaymentAddress = ByteString.FromBase64("WYbTOrzjp13MrBDuTJOx3cPgfNe7wGoDVkLzR2u6t1l8T3AUioAhlt9MtKK/meDPc3oVOiP+6YyuZADNp5xwGAt/0d" +
                "+Y3gz+BPyBBCAyxRrjUVQ+Pfy3kySE8Ty+par7t9NW1Nd98TOlDPVlzQcCenNoaab3fsCx/IjHE4Scxq2l4qc7cIOu" +
                "cjBV2/z4XOw1QDhW/+2HbtgOU8aiHdfYJ55ux3EUWmFgnTsycH/RWFD8qzZLfor3lJe6eVulUtTXS4rCK7GJIS9Lsm" +
                "h7XLU9KxQ82QfDuSqcf8JvEr9RK0tbFmppu1tPIZ6zbA047ctBYybys1ulSnPZiukl+3xs+NqMn+4ruPG+6CQl6N1n" +
                "x73wR9tYeaT884Exj2uJqQSXm9XTrBgaUL9SBWwz4kK/sz3EyUnw5LLVPnqpT7XE+3Jp7QmPmGb/ojwduNWF0xQMjJ" +
                "lGxnjgwZr3VvHgpW6CIJ7I3oIVQ4NfPmKKBb+yFLXpG03cp5fpObjO0RxU2MhwuammYJeBvGR37BmdpkJgeNnypAwv" +
                "KJXZVhJxIko9EwHdqv41/UDgE4z7zfuvYKLegxXPheaPn+qolfvMgDca9LWNwKQT8IbQGIPsnV5ssYUYXpzcT/O02y" +
                "TuLnZWBf3nq+XNF1C53qfSPDzS97InlsHvWR9/oEJsOigzB04aMcYaZIQjjuSJkW7PLjDrVrNlUxxFh0/tj79YcL2K" +
                "ELcmWyo1RpPAuFKcL8Fo8by3/u+EkrOQmyjJ5zV+Mi0BGKxiFnaD6pdf"),
            AccountInfo = account,
        };
        var key = new ProfileKey(Enumerable.Repeat((byte)'x', 32).ToArray());
        var actual = SignalProfileData.Decode(key, result, AvatarUrls);
        Assert.AreEqual("Name", actual.Profile.GivenName);
        Assert.AreEqual("Family", actual.Profile.FamilyName);
        Assert.AreEqual("About", actual.Profile.About);
        Assert.AreEqual("X", actual.Profile.AboutEmoji);
        Assert.IsNull(actual.Profile.AvatarUrl);
        Assert.AreEqual(true, actual.Profile.PhoneNumberSharing);
        Assert.AreEqual(ByteString.CopyFrom(Enumerable.Repeat((byte)255, 15).ToArray()), actual.Profile.PaymentAddress);
        Assert.IsEmpty(actual.Profile.BadgeIds!);
        Assert.AreEqual(account.IdentityKey, ByteString.CopyFrom(actual.IdentityKey.Serialize()));
        Assert.AreEqual(account.UnidentifiedAccessKeyFingerprint, actual.UnidentifiedAccessKeyFingerprint);
        Assert.IsFalse(actual.UnrestrictedUnidentifiedAccess);
        Assert.IsNull(actual.Etag);
        Assert.IsNull(actual.V2DataHash);
    }

    private static ByteString ProfileFixturePublicKey(string randomness) =>
        ByteString.CopyFrom(PrivateKey.Deserialize(Convert.FromHexString(randomness)).GetPublicKey().Serialize());
}
