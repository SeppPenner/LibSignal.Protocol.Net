// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkCredential;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Common = LibSignal.Net.Grpc.Common;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const ulong ReferenceAvatarTime = 86_400 * 100;
    private const int ReferenceAvatarRotation = 3;
    private static readonly byte[] ReferenceAvatarRandomness =
        Convert.FromHexString("b2f7f581d6de3c06a822fd6e7e8265fbc00f8401696a5bdc34f5a6d2ff3f922f");

    /// <summary>Checks exact seeded avatar credential issuance and the original missing-key reply.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalAvatarCredential(bool missingKey)
    {
        var (aci, key, server, context, issued) = ReferenceAvatarCredentialFixture();
        using var remote = new Reply(ProfilePath + "GetAvatarCredential", new Profile.GetAvatarCredentialRequest
        {
            AvatarCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        }, missingKey ? new Profile.GetAvatarCredentialResponse { MissingZkCredentialKey = new() }
            : new Profile.GetAvatarCredentialResponse { AvatarCredential = ByteString.CopyFrom(issued.Serialize()) },
            expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.GetAvatarCredentialAsync(aci, key, ReferenceAvatarRotation, server, ReferenceAvatarTime,
            ReferenceAvatarRandomness, CancellationToken.None);
        if (missingKey)
        {
            var error = await Assert.ThrowsExactlyAsync<SignalServiceException<ProfileServiceError>>(() => pending);
            Assert.AreEqual(ProfileServiceError.MissingZkCredentialKey, error.Error);
        }
        else
        {
            var expected = context.Receive(issued, server, ReferenceAvatarTime);
            CollectionAssert.AreEqual(expected.Serialize(), (await pending).Serialize());
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks all three original anonymous avatar TTL replies using the exact credential presentation.</summary>
    [TestMethod]
    [DataRow("found")]
    [DataRow("not found")]
    [DataRow("invalid")]
    public async Task OriginalExtendAvatarTtl(string outcome)
    {
        var credential = ReferenceAvatarPresentation();
        var response = outcome switch
        {
            "found" => new Profile.ExtendAvatarTTLResponse { Url = "https://cdn.signal.org/asdf" },
            "not found" => new Profile.ExtendAvatarTTLResponse { NotFound = new() },
            _ => new Profile.ExtendAvatarTTLResponse { InvalidCredentialPresentation = new() },
        };
        using var remote = new Reply(AnonymousProfilePath + "ExtendAvatarTTL", new Profile.ExtendAvatarTTLRequest
        {
            AvatarCredentialPresentation = ByteString.CopyFrom(credential.Serialize()),
        }, response, expectAuthorization: false);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.ExtendAvatarTtlAsync(credential);
        if (outcome == "invalid")
            await CheckAvatarRejection(pending);
        else
            Assert.AreEqual(outcome == "found" ? "https://cdn.signal.org/asdf" : null, await pending);
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the original anonymous avatar deletion success and failed credential replies.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalDeleteAvatar(bool rejected)
    {
        var credential = ReferenceAvatarPresentation();
        var response = rejected ? new Profile.DeleteAvatarResponse { InvalidCredentialPresentation = new() }
            : new Profile.DeleteAvatarResponse { Success = new() };
        using var remote = new Reply(AnonymousProfilePath + "DeleteAvatar", new Profile.DeleteAvatarRequest
        {
            AvatarCredentialPresentation = ByteString.CopyFrom(credential.Serialize()),
        }, response, expectAuthorization: false);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.DeleteAvatarAsync(credential);
        if (rejected)
            await CheckAvatarRejection(pending);
        else
            await pending;
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the original complete S3 upload form and failure for an invalid credential presentation.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalAvatarUploadForm(bool rejected)
    {
        var credential = ReferenceAvatarPresentation();
        var form = new Common.S3UploadForm
        {
            Key = "key", Credential = "credential", Acl = "acl", Algorithm = "Floyd\u2013Warshall",
            Date = "today", Policy = "policy", Signature = "abcd",
        };
        using var remote = new Reply(AnonymousProfilePath + "GetAvatarUploadForm", new Profile.GetAvatarUploadFormRequest
        {
            AvatarCredentialPresentation = ByteString.CopyFrom(credential.Serialize()), UploadLength = 1234,
        }, rejected ? new Profile.GetAvatarUploadFormResponse { InvalidCredentialPresentation = new() }
            : new Profile.GetAvatarUploadFormResponse { AvatarUploadForm = form }, expectAuthorization: false);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.GetAvatarUploadFormAsync(credential, 1234);
        if (rejected)
            await CheckAvatarRejection(pending);
        else
            Assert.AreEqual(form, await pending);
        Assert.AreEqual(1, remote.Calls);
    }

    private static async Task CheckAvatarRejection(Task pending)
    {
        var error = await Assert.ThrowsExactlyAsync<SignalServiceException<ProfileServiceError>>(() => pending);
        Assert.AreEqual(ProfileServiceError.InvalidAvatarCredentialPresentation, error.Error);
    }

    private static AvatarUploadCredentialPresentation ReferenceAvatarPresentation()
    {
        var (_, _, server, context, issued) = ReferenceAvatarCredentialFixture();
        var credential = context.Receive(issued, server, ReferenceAvatarTime);
        return credential.Present(server, Enumerable.Repeat((byte)7, 32).ToArray());
    }

    private static (Aci Aci, ZkCredentialKeyPair Key, GenericServerPublicParams Server,
        AvatarUploadCredentialRequestContext Context, AvatarUploadCredentialResponse Issued) ReferenceAvatarCredentialFixture()
    {
        var aci = new Aci(new Guid(Enumerable.Repeat((byte)1, 16).ToArray()));
        var key = ZkCredentialKeyPair.Generate(Enumerable.Repeat((byte)2, 32).ToArray());
        var issuer = GenericServerSecretParams.Generate(new byte[32], CredentialMode.Standard);
        var context = AvatarUploadCredentialRequestContext.Create(aci, key, ReferenceAvatarRotation, ReferenceAvatarRandomness);
        var issued = context.Request.Issue(aci, key.GetPublicKey(), ReferenceAvatarRotation, ReferenceAvatarTime, issuer,
            Enumerable.Repeat((byte)6, 32).ToArray());
        return (aci, key, issuer.GetPublicParams(), context, issued);
    }
}
