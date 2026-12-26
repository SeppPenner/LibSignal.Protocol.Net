// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/accounts.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Account = LibSignal.Net.Grpc.Account;
using Challenge = LibSignal.Net.Grpc.Challenge;
using Common = LibSignal.Net.Grpc.Common;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Checks all seven original account identity replies and their independent optional values.</summary>
    [TestMethod]
    [DataRow("username and link")]
    [DataRow("neither")]
    [DataRow("username only")]
    [DataRow("link only")]
    [DataRow("numberless")]
    [DataRow("unknown identifier")]
    [DataRow("missing")]
    public async Task OriginalGrpcAccountIdentity(string scenario)
    {
        var aci = new Aci(new Guid(ProfileReferenceAci));
        var pni = new Pni(new Guid(ProfileReferencePni));
        var link = new Guid("35896a91-e44c-425c-a219-72e2d84b960a");
        var hash = ByteString.CopyFrom(Enumerable.Repeat((byte)0x88, 32).ToArray());
        const string number = "+18005550123";
        bool hashPresent = scenario is "username and link" or "username only" or "numberless";
        bool linkPresent = scenario is "username and link" or "link only" or "numberless";
        bool numberPresent = scenario != "numberless";
        var identifiers = new Common.AccountIdentifiers
        {
            E164 = numberPresent ? number : "",
            UsernameHash = hashPresent ? hash : ByteString.Empty,
            UsernameLinkHandle = linkPresent ? ByteString.CopyFrom(link.ToByteArray(bigEndian: true)) : ByteString.Empty,
            ServiceIdentifiers = { ChatConnection.ToGrpcServiceId(aci.ToServiceId()) },
        };
        if (scenario == "unknown identifier")
            identifiers.ServiceIdentifiers.Add(new Common.ServiceIdentifier { IdentityType = (Common.IdentityType)9000 });
        if (numberPresent)
            identifiers.ServiceIdentifiers.Add(ChatConnection.ToGrpcServiceId(pni.ToServiceId()));
        using var remote = new Reply(AccountsPath + "GetAccountIdentity", new Account.GetAccountIdentityRequest(),
            new Account.GetAccountIdentityResponse { AccountIdentifiers = scenario == "missing" ? null : identifiers },
            expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        if (scenario == "missing")
        {
            var failure = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetAccountIdentityAsync());
            Assert.AreEqual("Missing account identifiers.", failure.Message);
        }
        else
        {
            var expected = new AccountIdentity(aci, numberPresent ? pni : null, numberPresent ? E164.Parse(number) : null,
                hashPresent ? hash : null, linkPresent ? link : null);
            Assert.AreEqual(expected, await client.GetAccountIdentityAsync());
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the full original report in both formats and rejects either missing format.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("missing JSON")]
    [DataRow("missing text")]
    public async Task OriginalGrpcAccountDataReport(string outcome)
    {
        const string text = "Report ID: 4c0ca2aa-151b-4e9e-8bf4-ea2c64345a22\n" +
            "Report timestamp: 2026-11-26T12:34:56Z\n\n# Account\nPhone number: +15552338759\n";
        const string json = "\n" + """
                        {
                            "reportId": "4c0ca2aa-151b-4e9e-8bf4-ea2c64345a22",
                            "reportTimestamp": "2026-11-26T12:34:56Z",
                            "data": {
                                "account": {
                                    "phoneNumber": "+15552338759"
                                },
                                "devices": []
                            }
                        }
            """;
        using var remote = new Reply(AccountsPath + "GetAccountDataReport", new Account.GetAccountDataReportRequest(),
            new Account.GetAccountDataReportResponse { Json = outcome == "missing JSON" ? "" : json, Text = outcome == "missing text" ? "" : text },
            expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        if (outcome == "success")
            Assert.AreEqual(new AccountDataReport(json, text), await client.GetAccountDataReportAsync());
        else
            Assert.AreEqual("Missing account data report format.",
                (await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetAccountDataReportAsync())).Message);
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the original authenticated account settings and deletion requests, including exact derived SVR values.</summary>
    [TestMethod]
    [DataRow("delete")]
    [DataRow("set lock")]
    [DataRow("clear lock")]
    [DataRow("derived recovery")]
    [DataRow("raw recovery")]
    [DataRow("discoverable")]
    [DataRow("not discoverable")]
    public async Task OriginalGrpcAccountSettings(string operation)
    {
        var svr = new SvrKey(Enumerable.Repeat((byte)0x42, 32).ToArray());
        var (method, request, response) = ((string, IMessage, IMessage))(operation switch
        {
            "delete" => ("DeleteAccount", new Account.DeleteAccountRequest(), new Account.DeleteAccountResponse()),
            "set lock" => ("SetRegistrationLock", new Account.SetRegistrationLockRequest
            {
                RegistrationLock = ByteString.CopyFrom(Convert.FromHexString("45b43bb819964ad8ba1c7bcb42a3175eeaf7dd8d2f95728f811517c20dfe72e0")),
            }, new Account.SetRegistrationLockResponse()),
            "clear lock" => ("ClearRegistrationLock", new Account.ClearRegistrationLockRequest(), new Account.ClearRegistrationLockResponse()),
            "derived recovery" or "raw recovery" => ("SetRegistrationRecoveryPassword", new Account.SetRegistrationRecoveryPasswordRequest
            {
                RegistrationRecoveryPassword = ByteString.CopyFrom(Convert.FromHexString("a9fe57f1248e778519606d39502dd27eef87ee03a1fb91963df28dc7107cddca")),
            }, new Account.SetRegistrationRecoveryPasswordResponse()),
            _ => ("SetDiscoverableByPhoneNumber", new Account.SetDiscoverableByPhoneNumberRequest
            {
                DiscoverableByPhoneNumber = operation == "discoverable",
            }, new Account.SetDiscoverableByPhoneNumberResponse()),
        });
        using var remote = new Reply(AccountsPath + method, request, response, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        await (operation switch
        {
            "delete" => client.DeleteAccountAsync(),
            "set lock" => client.SetRegistrationLockAsync(svr),
            "clear lock" => client.ClearRegistrationLockAsync(),
            "derived recovery" => client.SetRegistrationRecoveryPasswordAsync(svr),
            "raw recovery" => client.SetRegistrationRecoveryPasswordAsync(svr.DeriveRegistrationRecoveryPassword()),
            _ => client.SetDiscoverableByPhoneNumberAsync(operation == "discoverable"),
        });
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks both original badge timestamps and visibility flags, backup tier, and empty and malformed replies.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("empty")]
    [DataRow("missing badge")]
    public async Task OriginalGrpcEntitlements(string outcome)
    {
        var response = new Account.GetEntitlementsResponse();
        if (outcome == "success")
        {
            response.Badges.Add(new Account.GetEntitlementsResponse.Types.BadgeEntitlement
            {
                BadgeId = "sprout", ExpirationEpochSeconds = 1800000000, Visible = false,
            });
            response.Badges.Add(new Account.GetEntitlementsResponse.Types.BadgeEntitlement
            {
                BadgeId = "gift", ExpirationEpochSeconds = 1800057600, Visible = true,
            });
            response.Backup = new() { Level = 200, ExpirationEpochSeconds = 1800000000 };
        }
        else if (outcome == "missing badge")
        {
            response.Badges.Add(new Account.GetEntitlementsResponse.Types.BadgeEntitlement
            {
                ExpirationEpochSeconds = 1800000000, Visible = true,
            });
        }
        using var remote = new Reply(AccountsPath + "GetEntitlements", new Account.GetEntitlementsRequest(), response, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        if (outcome == "missing badge")
        {
            Assert.AreEqual("Missing badge ID.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetEntitlementsAsync())).Message);
        }
        else
        {
            var result = await client.GetEntitlementsAsync();
            if (outcome == "empty")
            {
                Assert.IsEmpty(result.Badges);
                Assert.IsNull(result.Backup);
            }
            else
            {
                CollectionAssert.AreEqual(new[]
                {
                    new BadgeEntitlement("sprout", 1800000000, false), new BadgeEntitlement("gift", 1800057600, true),
                }, result.Badges.ToArray());
                Assert.AreEqual(new BackupEntitlement(200, 1800000000), result.Backup);
            }
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks all four authenticated capability replies, including unknown and absent fields.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("empty")]
    [DataRow("unknown")]
    [DataRow("missing")]
    public async Task OriginalGrpcAccountCapabilities(string outcome)
    {
        Common.DeviceCapability[] expected = outcome switch
        {
            "success" => [Common.DeviceCapability.SparsePostQuantumRatchet, Common.DeviceCapability.AttachmentBackfill,
                Common.DeviceCapability.OptionalPhoneNumber],
            "unknown" => [Common.DeviceCapability.UsernameChangeSyncMessage],
            _ => [],
        };
        var response = new Account.GetCapabilitiesResponse();
        if (outcome != "missing")
        {
            response.Capabilities = new();
            if (outcome == "unknown")
                response.Capabilities.Capabilities_.Add(Common.DeviceCapability.Unspecified);
            response.Capabilities.Capabilities_.AddRange(expected);
            if (outcome == "unknown")
                response.Capabilities.Capabilities_.Add((Common.DeviceCapability)1000);
        }
        using var remote = new Reply(AccountsPath + "GetCapabilities", new Account.GetCapabilitiesRequest(), response, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        if (outcome == "missing")
            Assert.AreEqual("Missing account capabilities.",
                (await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetAccountCapabilitiesAsync())).Message);
        else
            CollectionAssert.AreEquivalent(expected, (await client.GetAccountCapabilitiesAsync()).ToArray());
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the original push acceptance and CAPTCHA rejection messages.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalGrpcAccountChallenge(bool push)
    {
        var request = new Challenge.AnswerChallengeRequest { Token = "token" };
        if (push)
            request.Push = new() { Challenge = "push" };
        else
            request.Captcha = new() { Captcha = "captcha" };
        using var remote = new Reply("/org.signal.chat.challenge.Challenge/AnswerChallenge", request,
            new Challenge.AnswerChallengeResponse { Success = push }, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        Assert.AreEqual(push, push ? await client.AnswerPushChallengeAsync("token", "push") :
            await client.AnswerCaptchaChallengeAsync("token", "captcha"));
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks seeded credential key registration and the four original rotation IDs.</summary>
    [TestMethod]
    [DataRow(123ul, true)]
    [DataRow((ulong)long.MaxValue, true)]
    [DataRow(0ul, false)]
    [DataRow(ulong.MaxValue, false)]
    public async Task OriginalGrpcAccountZkCredential(ulong rotationId, bool valid)
    {
        var pair = ZkCredentialKeyPair.Generate(ReferenceAvatarRandomness);
        using var remote = new Reply(AccountsPath + "SetZkCredentialKey", new Account.SetZkCredentialKeyRequest
        {
            PublicKey = ByteString.CopyFrom(pair.GetPublicKey().Serialize()),
        }, new Account.SetZkCredentialKeyResponse { RotationId = rotationId }, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.SetZkCredentialKeyAsync(ReferenceAvatarRandomness, CancellationToken.None);
        if (valid)
        {
            var (keyPair, id) = await pending;
            CollectionAssert.AreEqual(pair.Serialize(), keyPair.Serialize());
            Assert.AreEqual((long)rotationId, id);
        }
        else
        {
            Assert.AreEqual("Invalid credential key rotation ID.",
                (await Assert.ThrowsExactlyAsync<InvalidDataException>(() => pending)).Message);
        }
        Assert.AreEqual(1, remote.Calls);
    }
}
