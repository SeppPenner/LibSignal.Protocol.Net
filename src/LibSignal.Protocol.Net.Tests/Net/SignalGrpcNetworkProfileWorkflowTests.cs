// SPDX-License-Identifier: AGPL-3.0-only
// Exercises lib/network/src/main/java/org/signal/network/service/ProfileServiceV2.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.Service.Profiles;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Common = LibSignal.Net.Grpc.Common;
using Profile = LibSignal.Net.Grpc.Profile;
using Remote = LibSignal.Net.Grpc.RemoteConfiguration;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Falls back only after anonymous authorization rejection and preserves the conditional profile tag.</summary>
    [TestMethod]
    public async Task ProfileV2RetriesRejectedAnonymousAuthorization()
    {
        var tag = ByteString.CopyFromUtf8("known-etag");
        using var rejected = new Reply(AnonymousProfilePath + "GetProfile", new Profile.GetProfileAnonymousRequest(),
            new Profile.GetProfileAnonymousResponse { FailedUnidentifiedAuthorization = new() }, message =>
            {
                var request = (Profile.GetProfileAnonymousRequest)message;
                Assert.AreEqual(tag, request.Request.Etag);
                Assert.AreEqual(16, request.UnidentifiedAccessKey.Length);
            }, expectAuthorization: false);
        using var matched = new Reply(ProfilePath + "GetProfile", new Profile.GetProfileRequest(),
            new Profile.GetProfileResponse { EtagMatched = true }, message =>
            {
                var request = (Profile.GetProfileRequest)message;
                Assert.AreEqual(tag, request.Etag);
            }, expectAuthorization: true);
        using var anonymous = rejected.CreateClient();
        using var authenticated = matched.CreateClient(authenticated: true);
        var profiles = new ProfileServiceV2(authenticated, anonymous, AvatarUrls, null!, AvatarCdn);
        byte[] key = Convert.FromHexString("00112233445566778899aabbccddeeff");

        Assert.IsNull(await profiles.GetProfileAsync(RoundTripProfileAci, RoundTripProfileKey, tag,
            SealedSendAuthorization.WithAccessKey(key)));
        Assert.AreEqual(1, rejected.Calls);
        Assert.AreEqual(1, matched.Calls);
    }

    /// <summary>Retries an explicitly overridable profile version conflict using the server's version.</summary>
    [TestMethod]
    public async Task ProfileV2RetriesAgainstReportedVersion()
    {
        var serverVersion = ByteString.CopyFrom(new byte[32]);
        using var missing = new Reply(ProfilePath + "GetProfile", new Profile.GetProfileRequest(),
            new Profile.GetProfileResponse { NotFound = new() }, _ => { }, expectAuthorization: true);
        int writes = 0;
        using var update = new Reply(ProfilePath + "SetProfile", new Profile.SetProfileRequest(), new Profile.SetProfileResponse(),
            expectAuthorization: true, createReplies: message =>
            {
                var request = (Profile.SetProfileRequest)message;
                Assert.IsTrue(request.ExpectedCurrentDataHash.IsEmpty);
                if (++writes == 1)
                {
                    Assert.HasCount(32, request.ExpectedCurrentVersion.ToByteArray());
                    Assert.IsFalse(serverVersion.Equals(request.ExpectedCurrentVersion));
                    return [new Profile.SetProfileResponse { ExpectedVersionWriteConflict = new() { CurrentProfileVersion = serverVersion } }];
                }
                Assert.IsTrue(serverVersion.Equals(request.ExpectedCurrentVersion));
                return [new Profile.SetProfileResponse { Result = new() }];
            });
        using var route = new ProfileWriteRoutes(missing, update);
        using var grpc = new SignalGrpcClient(new Uri("https://localhost"), new HttpMessageInvoker(route, disposeHandler: false),
            new Dictionary<string, string> { ["authorization"] = "Basic dGVzdDp0ZXN0" }, new SignalNetworkOptions(), ownsTransport: true);
        var profiles = new ProfileServiceV2(grpc, grpc, AvatarUrls, null!, AvatarCdn);
        var written = await profiles.SetProfileAsync(RoundTripProfileAci, RoundTripProfileKey, new SignalProfile(GivenName: "Alice"),
            current => { Assert.IsNull(current); return new ProfileAvatarChange.Keep(); }, overrideVersionConflict: true);
        Assert.IsNull(written.AvatarUrl);
        Assert.AreEqual(32, written.DataHash.Length);
        Assert.AreEqual(1, missing.Calls);
        Assert.AreEqual(2, update.Calls);
    }

    private sealed class ProfileWriteRoutes(Reply read, Reply write) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var target = request.RequestUri!.AbsolutePath == read.Path ? read : write;
            using var next = new HttpMessageInvoker(target, disposeHandler: false);
            return await next.SendAsync(request, cancellationToken);
        }
    }

    /// <summary>Revalidates the badge catalog conditionally and returns cached badges when a refresh fails.</summary>
    [TestMethod]
    public async Task ProfileV2CachesAndRevalidatesBadges()
    {
        var clock = new FakeTimeProvider();
        var etag = ByteString.CopyFromUtf8("badge-tag");
        var catalog = new Remote.Badges();
        catalog.Badges_.Add("supporter", new Common.Badge { Id = "supporter", Name = "Supporter" });
        int calls = 0;
        using var peer = new Reply("/org.signal.chat.remoteconfiguration.RemoteConfiguration/GetBadges",
            new Remote.GetBadgesRequest(), new Remote.GetBadgesResponse(), createReplies: message =>
            {
                int request = ++calls;
                Assert.AreEqual(request == 1 ? ByteString.Empty : etag, ((Remote.GetBadgesRequest)message).Etag);
                return request switch
                {
                    1 => [new Remote.GetBadgesResponse { TaggedBadges = new() { Badges = catalog, Etag = etag } }],
                    2 => [new Remote.GetBadgesResponse { EtagMatched = true }],
                    _ => throw new IOException("Catalog unavailable.")
                };
            });
        using var grpc = peer.CreateClient();
        var profiles = new ProfileServiceV2(grpc, grpc, AvatarUrls, null!, AvatarCdn, clock);

        Assert.AreEqual("Supporter", (await profiles.GetBadgesAsync())["supporter"].Name);
        clock.Advance(TimeSpan.FromMinutes(9));
        Assert.AreEqual("Supporter", (await profiles.GetBadgesAsync(forceRefresh: true))["supporter"].Name);
        Assert.AreEqual(1, calls);
        clock.Advance(TimeSpan.FromMinutes(1));
        Assert.AreEqual("Supporter", (await profiles.GetBadgesAsync(forceRefresh: true))["supporter"].Name);
        Assert.AreEqual(2, calls);
        clock.Advance(TimeSpan.FromDays(1));
        Assert.AreEqual("Supporter", (await profiles.GetBadgesAsync())["supporter"].Name);
        Assert.AreEqual(3, calls);
    }
}
