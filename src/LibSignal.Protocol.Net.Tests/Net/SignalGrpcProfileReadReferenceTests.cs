// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles/profile_utils.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Common = LibSignal.Net.Grpc.Common;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private static readonly Aci RoundTripProfileAci = new(Guid.Parse("02020202-0202-0202-0202-020202020202"));
    private static readonly ProfileKey RoundTripProfileKey = new(Enumerable.Repeat((byte)3, 32).ToArray());
    private static readonly AvatarCdnUrlValidation PrimaryAvatar = new([AvatarCdn]);
    private static readonly byte[] ProfileNonceStream = Convert.FromHexString(
        "9a3744504560639ec670b7a17d492b273e077b0a96bef58ba7760779e544546e000efec87c5749ec" +
        "1157912e0e171f60de9e5341348819a2de99f140c59a424c79b11434a5fdc770b93606144264009e");

    /// <summary>Reads both profile formats through the authenticated and anonymous endpoints for the original profiles.</summary>
    [TestMethod]
    [DataRow("maximum", false)]
    [DataRow("short", false)]
    [DataRow("empty", false)]
    [DataRow("alternate CDN", false)]
    [DataRow("outside CDN", false)]
    [DataRow("maximum", true)]
    [DataRow("short", true)]
    [DataRow("empty", true)]
    [DataRow("alternate CDN", true)]
    [DataRow("outside CDN", true)]
    public async Task OriginalGrpcProfileReads(string kind, bool anonymous)
    {
        SignalProfile input = ReferenceProfile(kind);
        using var random = new ProfileReferenceRandom();
        var (encoded, hash) = SignalProfileData.Encode(RoundTripProfileAci, RoundTripProfileKey, input, null, null, random);
        CheckReferenceProfileCiphertexts(encoded, ProfileReferenceCiphertextHashes(kind));
        var account = new Profile.AccountInfo
        {
            IdentityKey = ProfileFixturePublicKey("589272d43dae4be884d85842bf6d77020ea644ef8bc347f84796c77c584640b5"),
            UnidentifiedAccessKeyFingerprint = ByteString.CopyFrom(Enumerable.Repeat((byte)4, 32).ToArray()),
            UnrestrictedUnidentifiedAccess = kind == "maximum",
            BadgeIds = { encoded.BadgeIds },
        };
        var legacy = LegacyProfile(encoded);
        legacy.AccountInfo = account;
        legacy.AvatarUrl = input.AvatarUrl ?? "";
        var modern = new Profile.ProfileResult
        {
            Data = encoded.Data, PaymentAddress = encoded.PaymentAddress, AccountInfo = account,
        };
        modern.Etag = ByteString.CopyFrom(SignalProfileData.ComputeEtag(modern));
        SignalProfile expected = kind == "outside CDN" ? input with { AvatarUrl = null } : input;
        var urls = kind == "alternate CDN" ? AvatarUrls : PrimaryAvatar;
        var request = OriginalProfileReadRequest(RoundTripProfileAci, RoundTripProfileKey, ByteString.Empty);
        var auth = new Profile.GetProfileResponse { Profile = modern };
        var unauth = new Profile.GetProfileAnonymousResponse { Profile = modern };
        await CheckReadAsync(auth, unauth, expected, modern.Etag, hash);
        auth.LegacyProfile = legacy;
        unauth.ProfileV1 = legacy;
        await CheckReadAsync(auth, unauth, expected, null, null);
        if (kind == "outside CDN")
            return;

        var flippedEtag = ByteString.CopyFrom(modern.Etag.Select(value => (byte)~value).ToArray());
        var badEtag = modern.Clone();
        badEtag.Etag = flippedEtag;
        auth.Profile = badEtag;
        unauth.Profile = badEtag;
        await CheckReadAsync(auth, unauth, expected, null, hash);
        legacy.PhoneNumberSharing = ByteString.Empty;
        auth.LegacyProfile = legacy;
        unauth.ProfileV1 = legacy;
        await CheckReadAsync(auth, unauth, expected with { PhoneNumberSharing = null }, null, null);
        legacy.Name = ByteString.CopyFrom(legacy.Name.Select(value => (byte)~value).ToArray());
        var failure = await Assert.ThrowsExactlyAsync<SignalProfileDecodeException>(() => ReadAsync(auth, unauth));
        Assert.Contains("Name", failure.Message);
        Assert.Contains("authentication failed", failure.Message);

        async Task<FetchedSignalProfile?> ReadAsync(Profile.GetProfileResponse withAuth, Profile.GetProfileAnonymousResponse withoutAuth)
        {
            using var remote = anonymous
                ? new Reply(AnonymousProfilePath + "GetProfile", new Profile.GetProfileAnonymousRequest
                {
                    Request = request, UnidentifiedAccessKey = ByteString.CopyFrom(new byte[16]),
                }, withoutAuth, expectAuthorization: false)
                : new Reply(ProfilePath + "GetProfile", request, withAuth, expectAuthorization: true);
            using var client = remote.CreateClient(authenticated: true);
            return anonymous
                ? await client.GetAnonymousProfileAsync(RoundTripProfileAci, RoundTripProfileKey, SealedSendAuthorization.Unrestricted, urls)
                : await client.GetProfileAsync(RoundTripProfileAci, RoundTripProfileKey, urls);
        }

        async Task CheckReadAsync(Profile.GetProfileResponse withAuth, Profile.GetProfileAnonymousResponse withoutAuth,
            SignalProfile profile, ByteString? etag, ByteString? dataHash)
        {
            var actual = await ReadAsync(withAuth, withoutAuth);
            Assert.IsNotNull(actual);
            Assert.AreEqual(profile with { BadgeIds = null }, actual.Profile with { BadgeIds = null });
            CollectionAssert.AreEqual(profile.BadgeIds!.ToArray(), actual.Profile.BadgeIds!.ToArray());
            Assert.AreEqual(account.IdentityKey, ByteString.CopyFrom(actual.IdentityKey.Serialize()));
            Assert.AreEqual(account.UnidentifiedAccessKeyFingerprint, actual.UnidentifiedAccessKeyFingerprint);
            Assert.AreEqual(account.UnrestrictedUnidentifiedAccess, actual.UnrestrictedUnidentifiedAccess);
            Assert.AreEqual(etag, actual.Etag);
            Assert.AreEqual(dataHash, actual.V2DataHash);
        }
    }

    /// <summary>Checks exact conditional requests and endpoint-specific rejection on both profile endpoints.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task OriginalGrpcProfileConditional(bool anonymous, bool notFound)
    {
        var aci = new Aci(new Guid(Enumerable.Repeat((byte)1, 16).ToArray()));
        var key = new ProfileKey(Enumerable.Repeat((byte)2, 32).ToArray());
        var etag = ByteString.CopyFrom(Enumerable.Repeat((byte)4, 10).ToArray());
        var request = OriginalProfileReadRequest(aci, key, etag);
        using var remote = anonymous
            ? new Reply(AnonymousProfilePath + "GetProfile", new Profile.GetProfileAnonymousRequest
            {
                Request = request, UnidentifiedAccessKey = ByteString.CopyFrom(new byte[16]),
            }, notFound ? new Profile.GetProfileAnonymousResponse { NotFound = new() }
                : new Profile.GetProfileAnonymousResponse { EtagMatched = true }, expectAuthorization: false)
            : new Reply(ProfilePath + "GetProfile", request, notFound ? new Profile.GetProfileResponse { NotFound = new() }
                : new Profile.GetProfileResponse { EtagMatched = true }, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        Task<FetchedSignalProfile?> pending = anonymous
            ? client.GetAnonymousProfileAsync(aci, key, SealedSendAuthorization.Unrestricted, PrimaryAvatar, etag)
            : client.GetProfileAsync(aci, key, PrimaryAvatar, etag);
        if (notFound)
        {
            var error = await Assert.ThrowsExactlyAsync<SignalServiceException<ProfileServiceError>>(() => pending);
            Assert.AreEqual(ProfileServiceError.NotFound, error.Error);
        }
        else
        {
            Assert.IsNull(await pending);
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks both original anonymous authorization forms with accepted and rejected replies.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task OriginalGrpcProfileAuthorization(bool group, bool rejected)
    {
        var etag = ByteString.CopyFrom(Enumerable.Repeat((byte)3, 10).ToArray());
        var request = new Profile.GetProfileAnonymousRequest
        {
            Request = OriginalProfileReadRequest(RoundTripProfileAci, RoundTripProfileKey, etag),
        };
        SealedSendAuthorization authorization;
        if (group)
        {
            request.GroupSendToken = ByteString.FromBase64("ABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABo5c+LAQAA");
            authorization = SealedSendAuthorization.WithGroupToken(GroupSendFullToken.Deserialize(request.GroupSendToken.Span));
        }
        else
        {
            request.UnidentifiedAccessKey = ByteString.CopyFrom(Enumerable.Repeat((byte)4, 16).ToArray());
            authorization = SealedSendAuthorization.WithAccessKey(request.UnidentifiedAccessKey.Span);
        }
        using var remote = new Reply(AnonymousProfilePath + "GetProfile", request,
            rejected ? new Profile.GetProfileAnonymousResponse { FailedUnidentifiedAuthorization = new() }
                : new Profile.GetProfileAnonymousResponse { EtagMatched = true }, expectAuthorization: false);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.GetAnonymousProfileAsync(RoundTripProfileAci, RoundTripProfileKey, authorization, PrimaryAvatar, etag);
        if (rejected)
        {
            var error = await Assert.ThrowsExactlyAsync<SignalServiceException<ProfileServiceError>>(() => pending);
            Assert.AreEqual(ProfileServiceError.FailedUnidentifiedAuthorization, error.Error);
        }
        else
        {
            Assert.IsNull(await pending);
        }
        Assert.AreEqual(1, remote.Calls);
    }

    private static SignalProfile ReferenceProfile(string kind) => kind switch
    {
        "maximum" => MaximumProfile(),
        "short" => new SignalProfile(GivenName: "x", BadgeIds: []),
        "alternate CDN" => new SignalProfile(AvatarUrl: "https://cdn1.signal.org/abcd", BadgeIds: []),
        "outside CDN" => new SignalProfile(GivenName: "x", AvatarUrl: "https://not-a-signal-cdn.example.com/asdf", BadgeIds: []),
        _ => new SignalProfile(BadgeIds: []),
    };

    private static Profile.GetProfileRequest OriginalProfileReadRequest(Aci aci, ProfileKey key, ByteString etag) => new()
    {
        AccountIdentifier = new Common.ServiceIdentifier
        {
            IdentityType = Common.IdentityType.Aci, Uuid = ByteString.CopyFrom(aci.ToBinary()),
        },
        Version = ByteString.CopyFrom(key.GetVersion(aci).Bytes),
        Etag = etag,
    };

    private sealed class ProfileReferenceRandom : RandomNumberGenerator
    {
        private int offset;

        /// <inheritdoc/>
        public override void GetBytes(byte[] data)
        {
            ProfileNonceStream.AsSpan(offset, data.Length).CopyTo(data);
            offset += data.Length;
        }
    }
}
