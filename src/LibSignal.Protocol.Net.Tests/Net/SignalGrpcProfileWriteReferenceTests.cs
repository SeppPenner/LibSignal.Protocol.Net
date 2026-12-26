// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles/profile_utils.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Checks seeded profile writes with and without optimistic concurrency and all original server rejections.</summary>
    [TestMethod]
    [DataRow("maximum", false, "success")]
    [DataRow("maximum", true, "success")]
    [DataRow("short", false, "success")]
    [DataRow("short", true, "success")]
    [DataRow("empty", false, "success")]
    [DataRow("empty", true, "success")]
    [DataRow("alternate CDN", false, "success")]
    [DataRow("alternate CDN", true, "success")]
    [DataRow("maximum", true, "data conflict")]
    [DataRow("maximum", true, "version conflict")]
    [DataRow("maximum", true, "empty version conflict")]
    [DataRow("maximum", true, "payments forbidden")]
    public async Task OriginalGrpcProfileWrites(string kind, bool conditional, string outcome)
    {
        var profile = ReferenceProfile(kind);
        var response = outcome switch
        {
            "data conflict" => new Profile.SetProfileResponse { ExpectedDataWriteConflict = new() },
            "version conflict" => new Profile.SetProfileResponse
            {
                ExpectedVersionWriteConflict = new() { CurrentProfileVersion = ByteString.CopyFrom(Enumerable.Repeat((byte)6, 32).ToArray()) },
            },
            "empty version conflict" => new Profile.SetProfileResponse { ExpectedVersionWriteConflict = new() },
            "payments forbidden" => new Profile.SetProfileResponse { PaymentsForbiddenInRegion = new() },
            _ => new Profile.SetProfileResponse { Result = new() },
        };
        var expectedHash = conditional ? ByteString.CopyFrom(Enumerable.Repeat((byte)0x0a, 32).ToArray()) : null;
        var expectedVersion = conditional ? new ProfileKeyVersion(Enumerable.Repeat((byte)0x0b, 32).ToArray()) : null;
        var ciphertextHashes = ProfileReferenceCiphertextHashes(kind);
        using var remote = new Reply(ProfilePath + "SetProfile", new Profile.SetProfileRequest(), response, message =>
        {
            var request = (Profile.SetProfileRequest)message;
            Assert.AreEqual(ByteString.CopyFrom(RoundTripProfileKey.GetVersion(RoundTripProfileAci).Bytes), request.Version);
            Assert.AreEqual(ByteString.CopyFrom(RoundTripProfileKey.GetCommitment(RoundTripProfileAci).Serialize()), request.Commitment);
            ByteString actualHash = request.ExpectedCurrentDataHash;
            ByteString actualVersion = request.ExpectedCurrentVersion;
            Assert.AreEqual(expectedHash ?? ByteString.Empty, actualHash);
            Assert.AreEqual(expectedVersion is null ? ByteString.Empty : ByteString.CopyFrom(expectedVersion.Bytes), actualVersion);
            CollectionAssert.AreEqual(profile.BadgeIds!.ToArray(), request.BadgeIds);
            Assert.AreEqual(profile.AvatarUrl is null ? Profile.SetProfileV1Request.Types.AvatarChange.Clear :
                Profile.SetProfileV1Request.Types.AvatarChange.Unchanged, request.V1Request.AvatarChange);
            CheckReferenceProfileCiphertexts(request, ciphertextHashes);
        }, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        using var random = new ProfileReferenceRandom();
        var pending = client.SetProfileAsync(RoundTripProfileAci, RoundTripProfileKey, profile, AvatarUrls, expectedHash,
            expectedVersion, random, CancellationToken.None);
        switch (outcome)
        {
            case "success":
                Assert.AreEqual(ByteString.CopyFrom(Convert.FromHexString(ciphertextHashes.Data)), await pending);
                break;
            case "version conflict":
            case "empty version conflict":
                var conflict = await Assert.ThrowsExactlyAsync<ProfileVersionConflictException>(() => pending);
                Assert.AreEqual(outcome == "version conflict" ? string.Concat(Enumerable.Repeat("06", 32)) : null,
                    conflict.CurrentVersion?.ToString());
                break;
            default:
                var failure = await Assert.ThrowsExactlyAsync<SignalServiceException<ProfileServiceError>>(() => pending);
                Assert.AreEqual(outcome == "data conflict" ? ProfileServiceError.ExpectedDataWriteConflict :
                    ProfileServiceError.PaymentsForbiddenInRegion, failure.Error);
                break;
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Rejects each original invalid outgoing profile before dispatching a gRPC request.</summary>
    [TestMethod]
    [DataRow(nameof(SignalProfile.PhoneNumberSharing), 0)]
    [DataRow(nameof(SignalProfile.GivenName), 128)]
    [DataRow(nameof(SignalProfile.FamilyName), 128)]
    [DataRow(nameof(SignalProfile.About), 512)]
    [DataRow(nameof(SignalProfile.AboutEmoji), 32)]
    [DataRow(nameof(SignalProfile.AvatarUrl), 128)]
    [DataRow(nameof(SignalProfile.PaymentAddress), 550)]
    [DataRow("invalid avatar", 0)]
    public async Task OriginalGrpcProfileWriteValidation(string field, int limit)
    {
        var aci = new Aci(new Guid(Enumerable.Repeat((byte)4, 16).ToArray()));
        var key = new ProfileKey(Enumerable.Repeat((byte)0x73, 32).ToArray());
        var baseline = new SignalProfile(GivenName: "x");
        string oversized = new('L', limit + 1);
        var profile = field switch
        {
            nameof(SignalProfile.PhoneNumberSharing) => baseline with { PhoneNumberSharing = null },
            nameof(SignalProfile.GivenName) => baseline with { GivenName = oversized },
            nameof(SignalProfile.FamilyName) => baseline with { FamilyName = oversized },
            nameof(SignalProfile.About) => baseline with { About = oversized },
            nameof(SignalProfile.AboutEmoji) => baseline with { AboutEmoji = oversized },
            nameof(SignalProfile.AvatarUrl) => baseline with { AvatarUrl = (AvatarCdn + oversized)[..(limit + 1)] },
            nameof(SignalProfile.PaymentAddress) => baseline with { PaymentAddress = ByteString.CopyFromUtf8(oversized) },
            _ => new SignalProfile(AvatarUrl: "https://example.com/not-a-signal-cdn"),
        };
        using var remote = new Reply("/noGrpcEverGetsCalled", new Profile.SetProfileRequest(), new Profile.SetProfileResponse());
        using var client = remote.CreateClient(authenticated: true);
        var failure = await Assert.ThrowsExactlyAsync<ArgumentException>(() =>
            client.SetProfileAsync(aci, key, profile, PrimaryAvatar));
        Assert.AreEqual("profile", failure.ParamName);
        Assert.Contains(field switch
        {
            nameof(SignalProfile.PhoneNumberSharing) => "requires a phone number sharing flag",
            "invalid avatar" => "Invalid profile avatar URL.",
            _ => OverlongProfileIssue(field, limit),
        }, failure.Message);
        Assert.AreEqual(0, remote.Calls);
    }

    private static void CheckReferenceProfileCiphertexts(Profile.SetProfileRequest request, (string Data, string Legacy) expected)
    {
        Assert.AreEqual(expected.Data, Convert.ToHexStringLower(SHA256.HashData(request.Data.Span)));
        using var legacy = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        legacy.AppendData(request.PaymentAddress.Span);
        legacy.AppendData(request.V1Request.Name.Span);
        legacy.AppendData(request.V1Request.AboutEmoji.Span);
        legacy.AppendData(request.V1Request.About.Span);
        legacy.AppendData(request.V1Request.PhoneNumberSharing.Span);
        Assert.AreEqual(expected.Legacy, Convert.ToHexStringLower(legacy.GetHashAndReset()));
    }

    private static (string Data, string Legacy) ProfileReferenceCiphertextHashes(string kind) => kind switch
    {
        "maximum" => ("f7e3591c4ea0fadfaf819082bd8deb7c784f1744c29341216b86f8c330108533",
            "89bb0892f897223e9ad4f6bf6f0af066c407db69114338e223dcd73f7c11aa4e"),
        "short" => ("0bde73b6c8f4d54c244e28a85dcb8bd7d7da54b9836dcbc772ea92b8434e9f30",
            "2d1668e0f1708747647b38f027e1ab00f6f9911f21768a3356af2b85f9f8cb97"),
        "alternate CDN" => ("1c4ca780057cf671298ce7947bdc3aa4616e44a55cb12019e058965a2d93effa",
            "b57a6b39bff1a059c2b84a53adbdbbcc3ac475bab72a44ef8f089a0853956018"),
        "outside CDN" => ("c09c2e9709105a6113281a871ba46d9378c67d944daad0df967532d84f9b1286",
            "2d1668e0f1708747647b38f027e1ab00f6f9911f21768a3356af2b85f9f8cb97"),
        _ => ("7d14f75e5f539021ecb802cde4ef228005a4b39a5892b911520218bd8984e178",
            "b57a6b39bff1a059c2b84a53adbdbbcc3ac475bab72a44ef8f089a0853956018"),
    };
}
