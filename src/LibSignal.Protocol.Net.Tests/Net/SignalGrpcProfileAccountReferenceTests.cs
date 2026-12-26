// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Account = LibSignal.Net.Grpc.Account;
using Common = LibSignal.Net.Grpc.Common;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string AnonymousProfileAccountsPath = "/org.signal.chat.account.AccountsAnonymous/";
    private const string ProfileReferenceAci = "9d0652a3-dcc3-4d11-975f-74d61598733f";
    private const string ProfileReferencePni = "796abedb-ca4e-4f18-8803-1fde5b921f9f";

    /// <summary>Checks exact anonymous ACI and PNI requests and their original existence and timeout replies.</summary>
    [TestMethod]
    [DataRow(false, false, false)]
    [DataRow(false, true, false)]
    [DataRow(true, false, false)]
    [DataRow(true, true, false)]
    [DataRow(false, false, true)]
    public async Task OriginalGrpcAccountExistence(bool pni, bool found, bool deadline)
    {
        Guid uuid = new(pni ? ProfileReferencePni : ProfileReferenceAci);
        var id = pni ? new Pni(uuid).ToServiceId() : new Aci(uuid).ToServiceId();
        var request = new Account.CheckAccountExistenceRequest
        {
            ServiceIdentifier = new Common.ServiceIdentifier
            {
                IdentityType = pni ? Common.IdentityType.Pni : Common.IdentityType.Aci,
                Uuid = ByteString.CopyFrom(uuid.ToByteArray(bigEndian: true)),
            },
        };
        using var remote = new Reply(AnonymousProfileAccountsPath + "CheckAccountExistence", request,
            new Account.CheckAccountExistenceResponse { AccountExists = found }, expectAuthorization: false,
            grpcStatus: deadline ? 4 : 0);
        using var client = remote.CreateClient(authenticated: true);
        if (deadline)
        {
            var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(() => client.CheckAccountExistenceAsync(id));
            Assert.AreEqual(4, error.StatusCode);
            Assert.AreEqual(ChatFailureKind.Timeout, error.Kind);
        }
        else
        {
            Assert.AreEqual(found, await client.CheckAccountExistenceAsync(id));
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the original seven anonymous capabilities request and reply variants.</summary>
    [TestMethod]
    [DataRow("access")]
    [DataRow("empty")]
    [DataRow("unknown")]
    [DataRow("group")]
    [DataRow("unrestricted")]
    [DataRow("not found")]
    [DataRow("invalid access")]
    public async Task OriginalAnonymousProfileCapabilities(string scenario)
    {
        var uuid = Enumerable.Repeat((byte)1, 16).ToArray();
        var aci = new Aci(new Guid(uuid));
        var key = Enumerable.Repeat(scenario == "unrestricted" ? (byte)0 : (byte)2, 16).ToArray();
        var request = new Account.GetCapabilitiesAnonymousRequest
        {
            AccountIdentifier = new Common.ServiceIdentifier
            {
                IdentityType = Common.IdentityType.Aci, Uuid = ByteString.CopyFrom(uuid),
            },
        };
        SealedSendAuthorization authorization;
        if (scenario == "group")
        {
            request.GroupSendToken = ByteString.FromBase64("ABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABo5c+LAQAA");
            authorization = SealedSendAuthorization.WithGroupToken(GroupSendFullToken.Deserialize(request.GroupSendToken.Span));
        }
        else
        {
            request.UnidentifiedAccessKey = ByteString.CopyFrom(key);
            authorization = scenario == "unrestricted" ? SealedSendAuthorization.Unrestricted : SealedSendAuthorization.WithAccessKey(key);
        }
        Common.DeviceCapability[] expected = scenario switch
        {
            "empty" => [],
            "unknown" => [Common.DeviceCapability.UsernameChangeSyncMessage],
            _ => [Common.DeviceCapability.SparsePostQuantumRatchet, Common.DeviceCapability.AttachmentBackfill,
                Common.DeviceCapability.OptionalPhoneNumber],
        };
        var response = new Account.GetCapabilitiesAnonymousResponse();
        ProfileServiceError? rejection = null;
        if (scenario == "not found")
        {
            response.NotFound = new();
            rejection = ProfileServiceError.NotFound;
        }
        else if (scenario == "invalid access")
        {
            response.FailedUnidentifiedAuthorization = new();
            rejection = ProfileServiceError.FailedUnidentifiedAuthorization;
        }
        else
        {
            response.Capabilities = new();
            response.Capabilities.Capabilities_.AddRange(expected);
            if (scenario == "unknown")
                response.Capabilities.Capabilities_.Add((Common.DeviceCapability)1000);
        }
        using var remote = new Reply(AnonymousProfileAccountsPath + "GetCapabilities", request, response, expectAuthorization: false);
        using var client = remote.CreateClient(authenticated: true);
        if (rejection is { } error)
        {
            var rejected = await Assert.ThrowsExactlyAsync<SignalServiceException<ProfileServiceError>>(() =>
                client.GetAnonymousAccountCapabilitiesAsync(aci, authorization));
            Assert.AreEqual(error, rejected.Error);
        }
        else
        {
            var actual = await client.GetAnonymousAccountCapabilitiesAsync(aci, authorization);
            CollectionAssert.AreEquivalent(expected, actual.ToArray());
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks request binding and every original profile key credential reply.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("missing")]
    [DataRow("garbage")]
    [DataRow("expiration")]
    [DataRow("not found")]
    [DataRow("auth failed")]
    public async Task OriginalGrpcProfileKeyCredential(string scenario)
    {
        const ulong today = 86_400ul * 20_000;
        ulong now = today + 123;
        var aci = new Aci(new Guid(ProfileReferenceAci));
        var key = new ProfileKey(Enumerable.Repeat((byte)'p', 32).ToArray());
        var server = ServerSecretParams.Generate(Enumerable.Repeat((byte)1, 32).ToArray());
        var context = ProfileKeyCredentialRequestContext.Create(aci, key, Enumerable.Repeat((byte)2, 32).ToArray());
        var signed = context.Request.Issue(server, aci, key.GetCommitment(aci),
            today + 2 * 86_400 + (scenario == "expiration" ? 1ul : 0ul), Enumerable.Repeat((byte)3, 32).ToArray());
        var request = new Profile.GetProfileKeyCredentialRequest
        {
            AccountIdentifier = new Common.ServiceIdentifier
            {
                IdentityType = Common.IdentityType.Aci, Uuid = ByteString.CopyFrom(new Guid(ProfileReferenceAci).ToByteArray(bigEndian: true)),
            },
            CredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
            CredentialType = Profile.CredentialType.ExpiringProfileKey,
            UnidentifiedAccessKey = ByteString.CopyFrom(key.DeriveAccessKey()),
        };
        var response = scenario switch
        {
            "missing" => new Profile.GetProfileKeyCredentialResponse(),
            "garbage" => new Profile.GetProfileKeyCredentialResponse { Result = new() },
            "not found" => new Profile.GetProfileKeyCredentialResponse { NotFound = new() },
            "auth failed" => new Profile.GetProfileKeyCredentialResponse { FailedUnidentifiedAuthorization = new() { Description = "bad" } },
            _ => new Profile.GetProfileKeyCredentialResponse { Result = new() { ProfileKeyCredential = ByteString.CopyFrom(signed.Serialize()) } },
        };
        using var remote = new Reply(AnonymousProfilePath + "GetProfileKeyCredential", request, response, expectAuthorization: false);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.GetProfileKeyCredentialAsync(context, server.GetPublicParams(), DateTimeOffset.FromUnixTimeSeconds((long)now));
        switch (scenario)
        {
            case "success":
                var expected = context.Receive(server.GetPublicParams(), signed, now);
                CollectionAssert.AreEqual(expected.Serialize(), (await pending).Serialize());
                break;
            case "not found":
            case "auth failed":
                var rejected = await Assert.ThrowsExactlyAsync<ChatResponseException>(() => pending);
                Assert.AreEqual(scenario == "not found" ? 404 : 403, rejected.Response.StatusCode);
                Assert.AreEqual(ChatFailureKind.ServiceSpecific, rejected.Kind);
                break;
            default:
                var invalid = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => pending);
                Assert.Contains(scenario switch
                {
                    "missing" => "missing response",
                    "garbage" => "Failed to deserialize",
                    _ => "Verification failure",
                }, invalid.Message);
                break;
        }
        Assert.AreEqual(1, remote.Calls);
    }
}
