// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles.rs and rust/net/chat/src/grpc/profiles/profile_utils.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string ProfilePath = "/org.signal.chat.profile.Profile/";
    private const string AnonymousProfilePath = "/org.signal.chat.profile.ProfileAnonymous/";
    private const string AvatarCdn = "https://cdn.signal.org/";
    private static readonly AvatarCdnUrlValidation AvatarUrls = new([AvatarCdn, "https://cdn1.signal.org/"]);

    /// <summary>Reproduces the upstream truncated TupleHash profile entity tags.</summary>
    [TestMethod]
    [DataRow(0, "6NXrB3FC907RoA==")]
    [DataRow(1, "zrvx5cC+UDrLzQ==")]
    [DataRow(2, "AS2DN9M/IapIgA==")]
    [DataRow(3, "AS2DN9M/IapIgA==")]
    [DataRow(4, "ZKDfIrGEKT1+Sw==")]
    [DataRow(5, "5CWKoXAq1/cuAg==")]
    public void ProfileEtagMatchesServer(int scenario, string expected)
    {
        var result = new Profile.ProfileResult();
        switch (scenario)
        {
            case 0:
                result.AccountInfo = new();
                break;
            case 1:
                result.Data = ByteString.CopyFromUtf8("profile-data");
                result.PaymentAddress = ByteString.CopyFromUtf8("payment-address");
                result.AccountInfo = new()
                {
                    IdentityKey = ByteString.CopyFromUtf8("identity-key"), UnidentifiedAccessKeyFingerprint = ByteString.CopyFromUtf8("uak-checksum"),
                    UnrestrictedUnidentifiedAccess = true, BadgeIds = { "badge-a", "badge-b" },
                };
                break;
            case 2:
            case 3:
                result.AccountInfo = new();
                result.AccountInfo.BadgeIds.AddRange(scenario == 2 ? ["badgeZ", "badgeQ", "badgeQQ"] : ["badgeQQ", "badgeQ", "badgeZ"]);
                break;
            case 4:
                result.Data = ByteString.CopyFrom([171, 205, 225, 35]);
                break;
            case 5:
                result.PaymentAddress = ByteString.CopyFrom([171, 205, 225, 35]);
                break;
        }
        foreach (ByteString etag in new[] { ByteString.Empty, ByteString.CopyFromUtf8("etag") })
        {
            result.Etag = etag;
            Assert.AreEqual(expected, Convert.ToBase64String(SignalProfileData.ComputeEtag(result)));
        }
    }

    /// <summary>Fetches a profile encrypted with the upstream v2 format and verifies its fields and ciphertext hash.</summary>
    [TestMethod]
    [DataRow(false, true)]
    [DataRow(true, true)]
    [DataRow(false, false)]
    public async Task GetProfileV2Vector(bool anonymous, bool includeEtag)
    {
        var aci = new Aci(new Guid(Enumerable.Repeat((byte)0xac, 16).ToArray()));
        var key = new ProfileKey(Enumerable.Repeat((byte)0x23, 32).ToArray());
        var data = ByteString.FromBase64(
            "PHMLjXvEvMSCxpgtkD1RY+06P5GgrLU7kR1wyeSbwAvd7s+QTwkkYgcK8mVNa7jhHxS4OgqBQEGy9" +
            "dQJiCW/f1fYFtxpj/9aiqoLq/MShbimVynrs5B9G17XYFch/WL9hRFy6wFp4/OeFgp88rtWph9S2IZ" +
            "xEzPS4sz6Pyml/fHgxSAinsnyFeJWFSFzrfcr0Q9YBSS+ItrL/ql29bKQfW60VwC6S/XfXjowKjNbD" +
            "80flQYX8LoZEXacLD5YuP4laqZLeaP3uuhbh3r9HmKrQOZW26ZzNOS4h5WGaOzPBoN7cMxjLODlUmo" +
            "+lu3bOaUIRsocAR1jXmHbkUWpXA7rEqykAWf73RoRA36f1EDj1YsVezyY33DF1jOD4Gtp9nt0e4+ng" +
            "iuDjfS1TQCbHTGD");
        var payment = ByteString.FromBase64(
            "VzaW2lA3ODh5R9wj7i38lDEBpPOo+cJqnAlnyIRPQnPndkhYbRiPUDS9FatBSsyKTW//JNGDH1vYy" +
            "cUkLGsXkGi3WQ17XBtYJbYoy+YsBqUPPnIvUUR3ePGPTJ3EHNYdbpWyQ6LtBbP0H7UuyTRhqtV3oB3" +
            "m1sO9kYe1dYd8YCRSftvpMQSZ2+34V50tN+C1VvLavEAN4OUBwvN3FhscbNJ97S4n2emQ4gRKkTwCO" +
            "nWYYnlHJJB8pf0IRh2fAO1JCHjqQl2Pwq6tsPjkgfae91PUM1Au3ldOXjBSkwrf+HjeY6RUNvfsTDw" +
            "+MdW9qM2RGUkn5y2mnN2WHoMh5FjuqPLorXj9sHO6Ye1Krb1hbO9zjFz5HeDGqXw8f/R0dAxv4Ohyj" +
            "k0D0M0ts9CahWmgrrnOB6QjgloLPNmTfUMMiMmRgvpyzZSQOQyUaxYKY0lAvN85HW0N0w2Yvjjjm5/" +
            "1PEHIxL1ygjIUcNoCZuFHL25u1CZ0MX9oXvnl/VyFJeXTu154LDs09DGhUYxtmHM7lxHgLr5jMMl33" +
            "HQDrTEVZnq6N0X3kkDnvgScjGqAVaAP1vD4CDdUoRjyLj7O88lBuzLwJToSQC9g6S7xi/H8Yk0odEt" +
            "fgDNC8802Y6OnT13LsOdV/lds0s+GZzi5uz2i5sEZcCy8mKlR0oOLr8Psi7pW2ai16W+E+iMwvffrI" +
            "+jQBqKmuiyr5Syt8Pvx3OwWzjeOh46y3PlQ6dLpHM90ws63IIDmlJNtoJxzX+/9l9EbMmMA0/gi");
        var account = new Profile.AccountInfo
        {
            IdentityKey = ProfileFixturePublicKey("b3be8fa397bf8a098c30ee869f324c172fe42529b05c51ccf04eec037ba12b97"),
            UnidentifiedAccessKeyFingerprint = ByteString.CopyFrom(Enumerable.Repeat((byte)0x0d, 32).ToArray()),
        };
        var result = new Profile.ProfileResult { Data = data, PaymentAddress = payment, AccountInfo = account };
        if (includeEtag)
            result.Etag = ByteString.CopyFrom(anonymous ? new byte[10] : SignalProfileData.ComputeEtag(result));
        var expectedRequest = new Profile.GetProfileRequest
        {
            AccountIdentifier = ChatConnection.ToGrpcServiceId(aci.ToServiceId()), Version = ByteString.CopyFrom(key.GetVersion(aci).Bytes),
        };
        using var fake = anonymous ? new Reply(AnonymousProfilePath + "GetProfile", new Profile.GetProfileAnonymousRequest
        {
            Request = expectedRequest, UnidentifiedAccessKey = ByteString.CopyFrom(key.DeriveAccessKey()),
        }, new Profile.GetProfileAnonymousResponse { Profile = result }, expectAuthorization: false)
            : new Reply(ProfilePath + "GetProfile", expectedRequest, new Profile.GetProfileResponse { Profile = result }, expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        var fetched = anonymous
            ? await client.GetAnonymousProfileAsync(aci, key, SealedSendAuthorization.WithAccessKey(key.DeriveAccessKey()), AvatarUrls)
            : await client.GetProfileAsync(aci, key, AvatarUrls);
        Assert.IsNotNull(fetched);
        Assert.AreEqual("Fnu", fetched.Profile.GivenName);
        Assert.AreEqual("Lnu", fetched.Profile.FamilyName);
        Assert.AreEqual("A bout", fetched.Profile.About);
        Assert.AreEqual("Y", fetched.Profile.AboutEmoji);
        Assert.AreEqual(AvatarCdn + "abcd", fetched.Profile.AvatarUrl);
        Assert.AreEqual(true, fetched.Profile.PhoneNumberSharing);
        Assert.AreEqual(ByteString.CopyFrom(Enumerable.Repeat((byte)0xec, 128).ToArray()), fetched.Profile.PaymentAddress);
        Assert.AreEqual(account.IdentityKey, ByteString.CopyFrom(fetched.IdentityKey.Serialize()));
        Assert.AreEqual(account.UnidentifiedAccessKeyFingerprint, fetched.UnidentifiedAccessKeyFingerprint);
        Assert.IsFalse(fetched.UnrestrictedUnidentifiedAccess);
        Assert.IsEmpty(fetched.Profile.BadgeIds!);
        Assert.AreEqual(anonymous || !includeEtag ? null : result.Etag, fetched.Etag);
        Assert.AreEqual(ByteString.CopyFrom(SHA256.HashData(data.Span)), fetched.V2DataHash);
    }

    /// <summary>Uploads the profile in both wire formats and returns the hash of the uploaded ciphertext.</summary>
    [TestMethod]
    public async Task SetProfileWritesV1AndV2()
    {
        var aci = new Aci(new Guid("00000000-0000-0000-0000-000000000001"));
        var key = new ProfileKey(new byte[32]);
        var priorHash = ByteString.CopyFrom(new byte[32]);
        var profile = new SignalProfile(new string('n', 128), new string('N', 128), new string('a', 512), new string('A', 32),
            AvatarCdn + new string('U', 128 - AvatarCdn.Length), true, ByteString.CopyFrom(new byte[550]), ["badge"]);
        ByteString? sentHash = null;
        using var fake = new Reply(ProfilePath + "SetProfile", new Profile.SetProfileRequest(), new Profile.SetProfileResponse { Result = new() }, message =>
        {
            var request = (Profile.SetProfileRequest)message;
            sentHash = ByteString.CopyFrom(SHA256.HashData(request.Data.Span));
            Assert.IsTrue(request.ExpectedCurrentDataHash.Equals(priorHash));
            Assert.AreEqual(ByteString.CopyFrom(key.GetVersion(aci).Bytes), request.Version);
            Assert.IsTrue(request.ExpectedCurrentVersion.Equals(request.Version));
            Assert.AreEqual(97, request.Commitment.Length);
            Assert.AreEqual(582, request.PaymentAddress.Length);
            Assert.AreEqual(285, request.V1Request.Name.Length);
            Assert.AreEqual(540, request.V1Request.About.Length);
            Assert.AreEqual(60, request.V1Request.AboutEmoji.Length);
            Assert.AreEqual(29, request.V1Request.PhoneNumberSharing.Length);
            var account = SampleProfileAccount();
            account.BadgeIds.AddRange(request.BadgeIds);
            var v1 = SignalProfileData.Decode(key, new Profile.LegacyProfileResult
            {
                AccountInfo = account, Name = request.V1Request.Name, About = request.V1Request.About,
                AboutEmoji = request.V1Request.AboutEmoji, AvatarUrl = profile.AvatarUrl,
                PhoneNumberSharing = request.V1Request.PhoneNumberSharing, PaymentAddress = request.PaymentAddress,
            }, AvatarUrls);
            var v2 = SignalProfileData.Decode(aci, key, new Profile.ProfileResult
            {
                AccountInfo = account, Data = request.Data, PaymentAddress = request.PaymentAddress,
            }, AvatarUrls);
            foreach (var fetched in new[] { v1, v2 })
            {
                CollectionAssert.AreEqual(profile.BadgeIds!.ToArray(), fetched.Profile.BadgeIds!.ToArray());
                Assert.AreEqual(profile with { BadgeIds = null }, fetched.Profile with { BadgeIds = null });
            }
        }, expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        var hash = await client.SetProfileAsync(aci, key, profile, AvatarUrls, priorHash, key.GetVersion(aci));
        Assert.AreEqual(sentHash, hash);
    }

    /// <summary>Preserves the server's current version when an optimistic profile write conflicts.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(31)]
    [DataRow(32)]
    public async Task SetProfileVersionConflict(int length)
    {
        var response = new Profile.SetProfileResponse
        {
            ExpectedVersionWriteConflict = new() { CurrentProfileVersion = ByteString.CopyFrom(new byte[length]) },
        };
        using var fake = new Reply(ProfilePath + "SetProfile", new Profile.SetProfileRequest(), response, _ => { });
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: false);
        Task<ByteString> Set() => client.SetProfileAsync(new Aci(Guid.Empty), new ProfileKey(new byte[32]), new SignalProfile(), AvatarUrls);
        if (length == 31)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Set);
        else
        {
            var error = await Assert.ThrowsExactlyAsync<ProfileVersionConflictException>(Set);
            Assert.AreEqual(length == 0 ? null : new string('0', 64), error.CurrentVersion?.ToString());
        }
    }

    /// <summary>Verifies avatar credential issuance and anonymous access to the upload form.</summary>
    [TestMethod]
    public async Task AvatarCredentialAndUploadForm()
    {
        const ulong redemptionTime = 1771545600;
        var aci = new Aci(Guid.Empty);
        var key = ZkCredentialKeyPair.Generate(new byte[32]);
        var server = GenericServerSecretParams.Generate(new byte[32], CredentialMode.Standard);
        var response = new Profile.GetAvatarCredentialResponse();
        using var issuer = new Reply(ProfilePath + "GetAvatarCredential", new Profile.GetAvatarCredentialRequest(), response, message =>
        {
            var request = AvatarUploadCredentialRequest.Deserialize(((Profile.GetAvatarCredentialRequest)message).AvatarCredentialRequest.Span);
            response.AvatarCredential = ByteString.CopyFrom(request.Issue(aci, key.GetPublicKey(), 17, redemptionTime,
                server, new byte[32]).Serialize());
        }, expectAuthorization: true);
        await using var issuerServer = await LoopbackGrpcService.StartAsync(issuer);
        using var authenticated = issuerServer.CreateClient(authenticated: true);
        var credential = await authenticated.GetAvatarCredentialAsync(aci, key, 17, server.GetPublicParams(), redemptionTime);
        var presentation = credential.Present(server.GetPublicParams(), new byte[32]);
        var form = new LibSignal.Net.Grpc.Common.S3UploadForm { Key = "avatar", Credential = "credential", Policy = "policy", Signature = "signature" };
        using var upload = new Reply(AnonymousProfilePath + "GetAvatarUploadForm", new Profile.GetAvatarUploadFormRequest
        {
            AvatarCredentialPresentation = ByteString.CopyFrom(presentation.Serialize()), UploadLength = 666,
        }, new Profile.GetAvatarUploadFormResponse { AvatarUploadForm = form }, expectAuthorization: false);
        await using var uploadServer = await LoopbackGrpcService.StartAsync(upload);
        using var anonymous = uploadServer.CreateClient(authenticated: true);
        Assert.AreEqual(form, await anonymous.GetAvatarUploadFormAsync(presentation, 666));
    }

    private static Profile.AccountInfo SampleProfileAccount() => new()
    {
        IdentityKey = ByteString.CopyFrom(PrivateKey.Deserialize(new byte[32]).GetPublicKey().Serialize()),
        UnidentifiedAccessKeyFingerprint = ByteString.CopyFrom(Enumerable.Repeat((byte)0x0d, 32).ToArray()),
    };
}
