// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/accounts.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Account = LibSignal.Net.Grpc.Account;
using Common = LibSignal.Net.Grpc.Common;
using GrpcMfaKeyType = LibSignal.Net.Grpc.Account.ListMfaKeysResponse.Types.MfaKeyMetadata.Types.MfaKeyType;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string AccountsPath = "/org.signal.chat.account.Accounts/";

    /// <summary>Decodes account identifiers and tolerates new identifier kinds.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(8)]
    public async Task AccountIdentityResponse(int scenario)
    {
        var aci = new Aci(new Guid("12345678-9abc-4def-8012-3456789abcde"));
        var pni = new Pni(new Guid("12345678-9abc-4def-8012-3456789abcdf"));
        var handle = new Guid("12345678-9abc-4def-8012-3456789abcd0");
        var identifiers = new Common.AccountIdentifiers();
        if (scenario != 3)
            identifiers.ServiceIdentifiers.Add(ChatConnection.ToGrpcServiceId(aci.ToServiceId()));
        identifiers.ServiceIdentifiers.Add(new Common.ServiceIdentifier { IdentityType = (Common.IdentityType)50 });
        if (scenario != 1)
        {
            identifiers.ServiceIdentifiers.Add(ChatConnection.ToGrpcServiceId(pni.ToServiceId()));
            identifiers.E164 = scenario == 6 ? "not a number" : "+12025550123";
            identifiers.UsernameHash = ByteString.CopyFrom(new byte[scenario == 7 ? 31 : 32]);
            identifiers.UsernameLinkHandle = ByteString.CopyFrom(handle.ToByteArray(true).AsSpan(0, scenario == 8 ? 15 : 16));
        }
        if (scenario is 4 or 5)
            identifiers.ServiceIdentifiers.Add(identifiers.ServiceIdentifiers[scenario == 4 ? 0 : 2].Clone());
        using var fake = new Reply(AccountsPath + "GetAccountIdentity", new Account.GetAccountIdentityRequest(),
            new Account.GetAccountIdentityResponse { AccountIdentifiers = scenario == 2 ? null : identifiers }, expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        if (scenario >= 2)
        {
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetAccountIdentityAsync());
            return;
        }
        var result = await client.GetAccountIdentityAsync();
        Assert.AreEqual(aci, result.Aci);
        Assert.AreEqual(scenario == 1 ? null : pni, result.Pni);
        Assert.AreEqual(scenario == 1 ? null : "+12025550123", result.PhoneNumber?.ToString());
        Assert.AreEqual(scenario == 1 ? null : handle, result.UsernameLinkHandle);
        Assert.AreEqual(scenario == 1 ? null : identifiers.UsernameHash, result.UsernameHash);
    }

    /// <summary>Filters unspecified and unknown capabilities and removes duplicates.</summary>
    [TestMethod]
    public async Task AccountCapabilitiesResponse()
    {
        var capabilities = new Account.Capabilities
        {
            Capabilities_ = { Common.DeviceCapability.Storage, (Common.DeviceCapability)99,
                Common.DeviceCapability.Unspecified, Common.DeviceCapability.Storage, Common.DeviceCapability.Transfer },
        };
        using var fake = new Reply(AccountsPath + "GetCapabilities", new Account.GetCapabilitiesRequest(),
            new Account.GetCapabilitiesResponse { Capabilities = capabilities });
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: false);
        Assert.IsTrue((await client.GetAccountCapabilitiesAsync()).SetEquals([Common.DeviceCapability.Storage, Common.DeviceCapability.Transfer]));
    }

    /// <summary>Converts badge and backup entitlements and rejects a missing badge identifier.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task AccountEntitlementsResponse(bool malformed)
    {
        var response = new Account.GetEntitlementsResponse
        {
            Backup = new() { Level = 201, ExpirationEpochSeconds = 1771545600 },
        };
        response.Badges.Add(new Account.GetEntitlementsResponse.Types.BadgeEntitlement
        {
            BadgeId = malformed ? "" : "badge", ExpirationEpochSeconds = 1771545600, Visible = true,
        });
        using var fake = new Reply(AccountsPath + "GetEntitlements", new Account.GetEntitlementsRequest(), response, expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        if (malformed)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetEntitlementsAsync());
        else
        {
            var result = await client.GetEntitlementsAsync();
            Assert.AreEqual(new BackupEntitlement(201, 1771545600), result.Backup);
            Assert.AreEqual(new BadgeEntitlement("badge", 1771545600, true), result.Badges.Single());
        }
    }

    /// <summary>Requires the account data report in both formats.</summary>
    [TestMethod]
    [DataRow("{}", "report", true)]
    [DataRow("{}", "", false)]
    [DataRow("", "report", false)]
    public async Task AccountDataReportResponse(string json, string report, bool valid)
    {
        using var fake = new Reply(AccountsPath + "GetAccountDataReport", new Account.GetAccountDataReportRequest(),
            new Account.GetAccountDataReportResponse { Json = json, Text = report }, expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        if (valid)
            Assert.AreEqual(new AccountDataReport(json, report), await client.GetAccountDataReportAsync());
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetAccountDataReportAsync());
    }

    /// <summary>Validates pending TOTP parameters and distinguishes server-side key limits.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    public async Task GenerateTotpResponse(int scenario)
    {
        var response = new Account.GenerateTotpKeyResponse();
        if (scenario <= 3)
        {
            response.KeyGenerated = new()
            {
                Key = ByteString.CopyFromUtf8("test key"),
                TotpParameters = scenario == 3 ? null : new() { Algorithm = "HmacSHA256",
                    PasswordLength = scenario == 1 ? 0u : 6u, TimeStepSeconds = scenario == 2 ? uint.MaxValue : 30u },
            };
        }
        else if (scenario == 5)
            response.TooManyTotpKeys = new();
        else if (scenario == 6)
            response.TooManyMfaKeys = new();
        using var fake = new Reply(AccountsPath + "GenerateTotpKey", new Account.GenerateTotpKeyRequest(), response,
            expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        if (scenario == 0)
        {
            PendingTotpKey key = await client.GenerateTotpKeyAsync();
            Assert.AreEqual("test key", key.Key.ToStringUtf8());
            Assert.AreEqual(new TotpParameters("HmacSHA256", 6, 30), key.Parameters);
        }
        else if (scenario <= 4)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GenerateTotpKeyAsync());
        else
        {
            var error = await Assert.ThrowsExactlyAsync<MfaException>(() => client.GenerateTotpKeyAsync());
            Assert.AreEqual(scenario == 5 ? MfaFailure.TooManyTotpKeys : MfaFailure.TooManyMfaKeys, error.Reason);
        }
    }

    /// <summary>Encrypts metadata in the confirm request and validates the server-assigned key ID.</summary>
    [TestMethod]
    [DataRow(0u)]
    [DataRow(127u)]
    [DataRow(128u)]
    public async Task ConfirmTotpKeyId(uint keyId)
    {
        var svrKey = new SvrKey(new byte[32]);
        var metadata = new MfaMetadata("test key", 24099);
        using var fake = new Reply(AccountsPath + "ConfirmTotpKey", new Account.ConfirmTotpKeyRequest(),
            new Account.ConfirmTotpKeyResponse { KeyConfirmed = new() { KeyId = keyId } }, message =>
            {
                var request = (Account.ConfirmTotpKeyRequest)message;
                Assert.AreEqual(123456u, request.OneTimePassword);
                var decrypted = new EncryptedMfaMetadata(request.MetadataCiphertext.Span).Decrypt(svrKey);
                Assert.AreEqual(metadata.Name, decrypted.Name);
                Assert.AreEqual(24000uL, decrypted.CreatedAtMilliseconds);
            });
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: false);
        if (keyId <= 127)
            Assert.AreEqual(keyId, (await client.ConfirmTotpKeyAsync(123456, metadata, svrKey)).Value);
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.ConfirmTotpKeyAsync(123456, metadata, svrKey));
    }

    /// <summary>Keeps recognized WebAuthn algorithm IDs and reports a response with only oversized IDs.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task WebAuthnAlgorithmIds(bool invalidOnly)
    {
        var parameters = new Account.StartWebAuthnRegistrationResponse.Types.WebAuthnCreateParameters
        {
            UserHandle = ByteString.CopyFromUtf8("user"),
            AllowedAlgorithms = { long.MaxValue },
            ExcludeCredentialIds = { ByteString.CopyFromUtf8("existing") },
        };
        if (!invalidOnly)
            parameters.AllowedAlgorithms.Add(-7);
        using var fake = new Reply(AccountsPath + "StartWebAuthnRegistration", new Account.StartWebAuthnRegistrationRequest(),
            new Account.StartWebAuthnRegistrationResponse { Params = parameters });
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: false);
        if (invalidOnly)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.StartWebAuthnRegistrationAsync());
        else
        {
            var result = await client.StartWebAuthnRegistrationAsync();
            Assert.AreEqual(parameters.UserHandle, result.UserHandle);
            Assert.AreEqual(-7, result.AllowedAlgorithms.Single());
            Assert.AreEqual(parameters.ExcludeCredentialIds[0], result.ExcludedCredentialIds.Single());
        }
    }

    /// <summary>Preserves the available factors and validates the optional WebAuthn challenge.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task StartMfaVerificationResponse(int scenario)
    {
        var response = new Account.StartMfaVerificationResponse { HasTotp = scenario != 1 };
        if (scenario != 0)
        {
            response.WebauthnAuthenticationParameters = new() { Challenge = ByteString.CopyFromUtf8("challenge"), TimeoutSeconds = 30 };
            if (scenario == 1)
                response.WebauthnAuthenticationParameters.AllowedCredentialIds.Add(ByteString.CopyFromUtf8("credential"));
        }
        using var fake = new Reply(AccountsPath + "StartMfaVerification", new Account.StartMfaVerificationRequest(), response);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: false);
        if (scenario == 2)
        {
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.StartMfaVerificationAsync());
            return;
        }
        var result = await client.StartMfaVerificationAsync();
        Assert.AreEqual(scenario == 0, result.HasTotp);
        if (scenario == 0)
            Assert.IsNull(result.WebAuthn);
        else
        {
            Assert.IsNotNull(result.WebAuthn);
            Assert.AreEqual("challenge", result.WebAuthn.Challenge.ToStringUtf8());
            Assert.AreEqual(TimeSpan.FromSeconds(30), result.WebAuthn.Timeout);
            Assert.AreEqual("credential", result.WebAuthn.AllowedCredentialIds.Single().ToStringUtf8());
        }
    }

    /// <summary>Sends the supplied verification factor and maps an unsuccessful ceremony to an MFA rejection.</summary>
    [TestMethod]
    [DataRow(false, true)]
    [DataRow(false, false)]
    [DataRow(true, true)]
    public async Task FinishMfaVerificationResponse(bool webAuthn, bool success)
    {
        var request = new Account.FinishMfaVerificationRequest();
        const string Json = "{ \"response\": \"test\" }";
        if (webAuthn)
            request.WebauthnAuthenticationResponseJson = Json;
        else
            request.TotpPassword = 123456;
        using var fake = new Reply(AccountsPath + "FinishMfaVerification", request,
            new Account.FinishMfaVerificationResponse { Success = success }, expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        Task Finish() => webAuthn ? client.FinishMfaVerificationAsync(Json) : client.FinishMfaVerificationAsync(123456);
        if (success)
            await Finish();
        else
            Assert.AreEqual(MfaFailure.VerificationFailed, (await Assert.ThrowsExactlyAsync<MfaException>(Finish)).Reason);
    }

    /// <summary>Sorts the keys and preserves individual metadata failures and unknown key kinds.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task MfaKeyList(bool invalidId)
    {
        var svrKey = new SvrKey(new byte[32]);
        var metadata = new MfaMetadata("confirmed", 12000);
        var ciphertext = ByteString.CopyFrom(metadata.Encrypt(svrKey, new byte[16]).Serialize());
        var response = new Account.ListMfaKeysResponse();
        response.Keys.Add(invalidId ? 128u : 127u, new() { Type = (GrpcMfaKeyType)999, MetadataCiphertext = ciphertext });
        response.Keys.Add(1, new() { Type = GrpcMfaKeyType.Webauthn, MetadataCiphertext = ByteString.CopyFrom(new byte[160]) });
        response.Keys.Add(0, new() { Type = GrpcMfaKeyType.Totp });
        using var fake = new Reply(AccountsPath + "ListMfaKeys", new Account.ListMfaKeysRequest(), response);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: false);
        if (invalidId)
        {
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.ListMfaKeysAsync(svrKey));
            return;
        }
        var keys = await client.ListMfaKeysAsync(svrKey);
        CollectionAssert.AreEqual(new[] { 0u, 1u, 127u }, keys.Select(key => key.Id.Value).ToArray());
        Assert.AreEqual(MfaKeyKind.Totp, keys[0].Kind);
        Assert.IsInstanceOfType<ArgumentException>(keys[0].MetadataError);
        Assert.AreEqual(MfaKeyKind.WebAuthn, keys[1].Kind);
        Assert.IsInstanceOfType<CryptographicException>(keys[1].MetadataError);
        Assert.AreEqual(MfaKeyKind.Unknown, keys[2].Kind);
        Assert.AreEqual(metadata.Name, keys[2].Metadata?.Name);
        Assert.AreEqual(metadata.CreatedAtMilliseconds, keys[2].Metadata?.CreatedAtMilliseconds);
    }
}
