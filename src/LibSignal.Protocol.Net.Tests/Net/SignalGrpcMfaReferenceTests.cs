// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/accounts.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Account = LibSignal.Net.Grpc.Account;
using MfaWire = LibSignal.Net.Grpc.Account.ListMfaKeysResponse.Types.MfaKeyMetadata;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string OriginalMfaAttestation = "test attestation object";
    private const string OriginalWebAuthnClientData = """{"type":"webauthn.create","challenge":"dGVzdA","origin":"https://signal.org"}""";
    private static readonly byte[] MfaIv = Convert.FromHexString("b2f7f581d6de3c06a822fd6e7e8265fb");
    private static readonly ByteString MfaCiphertext = ByteString.CopyFrom(Convert.FromHexString(
        "b2f7f581d6de3c06a822fd6e7e8265fb967ca8f515bc3d58ed6c8f2b4fcae20d8f8aa3ca02d1865b72e7679ce" +
        "cd4a355c1747b3b7523793178224596f987a49db316c083e963fe7e93c5cc9363f3e7bd8ee577c57b2abe53c9a146" +
        "06d41ad19646c9e981b01a868d567c27be1b2bdb945979180e56990a2a38b6dc79d4c4283f5e663714cf8f0002e" +
        "beb363c50db8cccbd81070e18ad93f7eecaf640dfc50004"));
    private static readonly ByteString NullNameMfaCiphertext = ByteString.CopyFrom(Convert.FromHexString(
        "b2f7f581d6de3c06a822fd6e7e8265fb52bd8a01eb4655d855889daf63cc5376366fcfe83c35db6db5b6c6c80" +
        "22255e2ecdee5b3ca0145f6e646446f7503886ad5d12245de1ea1b3daee7cd2526e0d6442da53797aa3bce97284be" +
        "858e61c79f9b3a6a736bb4923f15f4c2aa55315c8f4f96181fa0aea0cd37f8749a494edc0d7df08588a372f38ed56" +
        "8ef5334b6a8ca5695a3b9d194910cf58d27d64b43e0e4"));
    private static readonly ByteString InvalidUtf8MfaCiphertext = ByteString.CopyFrom(Convert.FromHexString(
        "b2f7f581d6de3c06a822fd6e7e8265fb8f3828af4e72e39c4bc815c16cbd5da0b4b5a27311c9326c85c0cc3c1" +
        "c61c7dd2ff870bf7a7e9b0cd3bb18cd72601695c4a44700541799a0c0d650d04e0dada7d1f2636bb02fd72c17b05d3" +
        "f69fb1bbcaa09e352f13e2aad070dc7510df212a0cc1c1331de11a82a1454f0412c1eaf2dc897fbc3fd48503d5436" +
        "2047bc068a6f93f1e0b80a6c9a3cd643faeeb045614c"));

    /// <summary>Matches the original encrypted metadata fixture byte for byte.</summary>
    [TestMethod]
    public void OriginalEncryptedMfaMetadata()
    {
        var metadata = OriginalMfaMetadata();
        var encrypted = metadata.Encrypt(OriginalMfaSvrKey(), MfaIv);
        CollectionAssert.AreEqual(MfaCiphertext.ToByteArray(), encrypted.Serialize());
        var decrypted = encrypted.Decrypt(OriginalMfaSvrKey());
        Assert.AreEqual(metadata.Name, decrypted.Name);
        Assert.AreEqual(metadata.CreatedAtMilliseconds, decrypted.CreatedAtMilliseconds);
    }

    /// <summary>Checks all original TOTP generation replies including code 13 transport failure.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("TOTP limit")]
    [DataRow("MFA limit")]
    [DataRow("missing")]
    [DataRow("missing parameters")]
    [DataRow("large parameters")]
    [DataRow("zero parameters")]
    [DataRow("transport")]
    public async Task OriginalGrpcGenerateTotp(string outcome)
    {
        var response = new Account.GenerateTotpKeyResponse();
        ByteString key = ByteString.CopyFromUtf8("test TOTP key bytes");
        switch (outcome)
        {
            case "TOTP limit":
                response.TooManyTotpKeys = new();
                break;
            case "MFA limit":
                response.TooManyMfaKeys = new();
                break;
            case "missing":
            case "transport":
                break;
            default:
                response.KeyGenerated = new()
                {
                    Key = key,
                    TotpParameters = outcome == "missing parameters" ? null : new()
                    {
                        Algorithm = "HmacSHA256", PasswordLength = outcome == "large parameters" ? uint.MaxValue : 6,
                        TimeStepSeconds = outcome == "zero parameters" ? 0u : 30u,
                    },
                };
                break;
        }
        using var remote = new Reply(AccountsPath + "GenerateTotpKey", new Account.GenerateTotpKeyRequest(), response,
            expectAuthorization: true, grpcStatus: outcome == "transport" ? 13 : 0);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.GenerateTotpKeyAsync();
        if (outcome == "success")
            Assert.AreEqual(new PendingTotpKey(key, new TotpParameters("HmacSHA256", 6, 30)), await pending);
        else
            await CheckOriginalMfaFailure(pending, outcome switch
            {
                "TOTP limit" => MfaFailure.TooManyTotpKeys,
                "MFA limit" => MfaFailure.TooManyMfaKeys,
                _ => null,
            }, outcome, outcome switch
            {
                "missing" => "Missing TOTP key response.",
                "missing parameters" => "Missing TOTP parameters.",
                _ => "Unreasonable TOTP parameters.",
            });
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the exact TOTP and WebAuthn confirmation requests and each original valid and invalid reply.</summary>
    [TestMethod]
    [DataRow(false, "success")]
    [DataRow(false, "refused")]
    [DataRow(false, "limit")]
    [DataRow(false, "missing")]
    [DataRow(false, "key ID")]
    [DataRow(false, "transport")]
    [DataRow(true, "success")]
    [DataRow(true, "refused")]
    [DataRow(true, "limit")]
    [DataRow(true, "missing")]
    [DataRow(true, "key ID")]
    [DataRow(true, "transport")]
    public async Task OriginalGrpcConfirmMfaKey(bool webAuthn, string outcome)
    {
        uint id = outcome == "key ID" ? 128u : 17u;
        var totpReply = outcome switch
        {
            "success" or "key ID" => new Account.ConfirmTotpKeyResponse { KeyConfirmed = new() { KeyId = id } },
            "refused" => new Account.ConfirmTotpKeyResponse { OneTimePasswordNotVerified = new() },
            "limit" => new Account.ConfirmTotpKeyResponse { TooManyMfaKeys = new() },
            _ => new Account.ConfirmTotpKeyResponse(),
        };
        var webAuthnReply = outcome switch
        {
            "success" or "key ID" => new Account.FinishWebAuthnRegistrationResponse { KeyConfirmed = new() { KeyId = id } },
            "refused" => new Account.FinishWebAuthnRegistrationResponse { KeyNotConfirmed = new() },
            "limit" => new Account.FinishWebAuthnRegistrationResponse { TooManyMfaKeys = new() },
            _ => new Account.FinishWebAuthnRegistrationResponse(),
        };
        int grpcStatus = outcome == "transport" ? 13 : 0;
        using var remote = webAuthn
            ? new Reply(AccountsPath + "FinishWebAuthnRegistration", new Account.FinishWebAuthnRegistrationRequest
            {
                AttestationObject = ByteString.CopyFromUtf8(OriginalMfaAttestation),
                CollectedClientDataJson = OriginalWebAuthnClientData, MetadataCiphertext = MfaCiphertext,
            }, webAuthnReply, expectAuthorization: true, grpcStatus: grpcStatus)
            : new Reply(AccountsPath + "ConfirmTotpKey", new Account.ConfirmTotpKeyRequest
            {
                OneTimePassword = 123456, MetadataCiphertext = MfaCiphertext,
            }, totpReply, expectAuthorization: true, grpcStatus: grpcStatus);
        using var client = remote.CreateClient(authenticated: true);
        var pending = webAuthn
            ? client.FinishWebAuthnRegistrationAsync("test attestation object"u8.ToArray(), OriginalWebAuthnClientData,
                OriginalMfaMetadata(), OriginalMfaSvrKey(), MfaIv, CancellationToken.None)
            : client.ConfirmTotpKeyAsync(123456, OriginalMfaMetadata(), OriginalMfaSvrKey(), MfaIv, CancellationToken.None);
        if (outcome == "success")
            Assert.AreEqual(new MfaKeyId(17), await pending);
        else
            await CheckOriginalMfaFailure(pending, outcome switch
            {
                "limit" => MfaFailure.TooManyMfaKeys,
                "refused" => webAuthn ? MfaFailure.WebAuthnRegistrationUnsuccessful : MfaFailure.OneTimePasswordNotVerified,
                _ => null,
            }, outcome, outcome == "key ID" ? "MFA key ID is out of range." :
                webAuthn ? "Missing WebAuthn registration response." : "Missing TOTP confirmation response.");
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks all original WebAuthn start replies, algorithm bounds and excluded credential IDs.</summary>
    [TestMethod]
    [DataRow("success")]
    [DataRow("no excluded IDs")]
    [DataRow("mixed algorithms")]
    [DataRow("no algorithms")]
    [DataRow("limit")]
    [DataRow("missing")]
    [DataRow("unusable algorithms")]
    [DataRow("transport")]
    public async Task OriginalGrpcWebAuthnRegistrationStart(string outcome)
    {
        var response = new Account.StartWebAuthnRegistrationResponse();
        if (outcome == "limit")
            response.TooManyMfaKeys = new();
        else if (outcome is not ("missing" or "transport"))
        {
            response.Params = new();
            if (outcome != "unusable algorithms")
            {
                response.Params.UserHandle = ByteString.CopyFromUtf8("test user handle");
                if (outcome != "no excluded IDs")
                    response.Params.ExcludeCredentialIds.AddRange([ByteString.CopyFromUtf8("credential one"), ByteString.CopyFromUtf8("credential two")]);
            }
            response.Params.AllowedAlgorithms.AddRange(outcome switch
            {
                "no algorithms" => [],
                "mixed algorithms" => [-7, (long)int.MinValue - 1, (long)int.MaxValue + 1, -257],
                "unusable algorithms" => [(long)int.MinValue - 1, (long)int.MaxValue + 1],
                _ => [-7, -257],
            });
        }
        using var remote = new Reply(AccountsPath + "StartWebAuthnRegistration", new Account.StartWebAuthnRegistrationRequest(),
            response, expectAuthorization: true, grpcStatus: outcome == "transport" ? 13 : 0);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.StartWebAuthnRegistrationAsync();
        if (outcome is "success" or "no excluded IDs" or "mixed algorithms" or "no algorithms")
        {
            var actual = await pending;
            Assert.AreEqual(ByteString.CopyFromUtf8("test user handle"), actual.UserHandle);
            CollectionAssert.AreEqual(outcome == "no algorithms" ? Array.Empty<int>() : new[] { -7, -257 }, actual.AllowedAlgorithms.ToArray());
            CollectionAssert.AreEqual(outcome == "no excluded IDs" ? Array.Empty<ByteString>() :
                new[] { ByteString.CopyFromUtf8("credential one"), ByteString.CopyFromUtf8("credential two") },
                actual.ExcludedCredentialIds.ToArray());
        }
        else
        {
            await CheckOriginalMfaFailure(pending, outcome == "limit" ? MfaFailure.TooManyMfaKeys : null, outcome,
                outcome == "unusable algorithms" ? "No usable WebAuthn algorithms." : "Missing WebAuthn registration parameters.");
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks every original MFA verification start reply and the complete WebAuthn challenge data.</summary>
    [TestMethod]
    [DataRow("both")]
    [DataRow("TOTP")]
    [DataRow("WebAuthn")]
    [DataRow("missing IDs")]
    [DataRow("empty")]
    public async Task OriginalGrpcMfaVerificationStart(string outcome)
    {
        bool totp = outcome is "both" or "TOTP";
        bool webAuthn = outcome is "both" or "WebAuthn" or "missing IDs";
        var response = new Account.StartMfaVerificationResponse { HasTotp = totp };
        if (webAuthn)
        {
            response.WebauthnAuthenticationParameters = new() { Challenge = ByteString.CopyFromUtf8("challenge"), TimeoutSeconds = 5 };
            if (outcome != "missing IDs")
                response.WebauthnAuthenticationParameters.AllowedCredentialIds.AddRange([ByteString.CopyFromUtf8("first"), ByteString.CopyFromUtf8("second")]);
        }
        using var remote = new Reply(AccountsPath + "StartMfaVerification", new Account.StartMfaVerificationRequest(), response, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.StartMfaVerificationAsync();
        if (outcome == "missing IDs")
            await CheckOriginalMfaFailure(pending, null, outcome, "Missing allowed WebAuthn credential IDs.");
        else
        {
            var actual = await pending;
            Assert.AreEqual(totp, actual.HasTotp);
            if (webAuthn)
            {
                Assert.IsNotNull(actual.WebAuthn);
                Assert.AreEqual(ByteString.CopyFromUtf8("challenge"), actual.WebAuthn.Challenge);
                Assert.AreEqual(TimeSpan.FromSeconds(5), actual.WebAuthn.Timeout);
                CollectionAssert.AreEqual(new[] { ByteString.CopyFromUtf8("first"), ByteString.CopyFromUtf8("second") },
                    actual.WebAuthn.AllowedCredentialIds.ToArray());
            }
            else
            {
                Assert.IsNull(actual.WebAuthn);
            }
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the two original verification completions and the exact code or JSON passed by the caller.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalGrpcMfaVerificationFinish(bool totp)
    {
        var request = totp ? new Account.FinishMfaVerificationRequest { TotpPassword = 123456 }
            : new Account.FinishMfaVerificationRequest { WebauthnAuthenticationResponseJson = "{}" };
        using var remote = new Reply(AccountsPath + "FinishMfaVerification", request,
            new Account.FinishMfaVerificationResponse { Success = totp }, expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        if (totp)
            await client.FinishMfaVerificationAsync(123456);
        else
            await CheckOriginalMfaFailure(client.FinishMfaVerificationAsync("{}"), MfaFailure.VerificationFailed, "refused", "");
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks original valid, unknown and malformed list entries independently, including decoded malformed names.</summary>
    [TestMethod]
    [DataRow("empty")]
    [DataRow("one")]
    [DataRow("several")]
    [DataRow("unreadable")]
    [DataRow("null name")]
    [DataRow("invalid UTF8")]
    [DataRow("short")]
    [DataRow("types")]
    [DataRow("unknown")]
    [DataRow("unspecified")]
    [DataRow("key ID")]
    [DataRow("transport")]
    public async Task OriginalGrpcListMfaKeys(string outcome)
    {
        var response = new Account.ListMfaKeysResponse();
        var exact = new MfaWire { MetadataCiphertext = MfaCiphertext, Type = MfaWire.Types.MfaKeyType.Totp };
        switch (outcome)
        {
            case "empty":
            case "transport":
                break;
            case "several":
                foreach (uint id in new uint[] { 127, 7, 0 })
                    response.Keys.Add(id, exact);
                break;
            case "types":
                response.Keys.Add(17, new MfaWire { MetadataCiphertext = MfaCiphertext, Type = MfaWire.Types.MfaKeyType.Webauthn });
                response.Keys.Add(18, exact);
                break;
            case "unknown":
            case "unspecified":
                response.Keys.Add(17, new MfaWire
                {
                    MetadataCiphertext = MfaCiphertext,
                    Type = outcome == "unknown" ? (MfaWire.Types.MfaKeyType)999 : MfaWire.Types.MfaKeyType.Unspecified,
                });
                break;
            case "unreadable":
            case "null name":
            case "invalid UTF8":
            case "short":
                var invalid = exact.Clone();
                invalid.MetadataCiphertext = outcome switch
                {
                    "null name" => NullNameMfaCiphertext,
                    "invalid UTF8" => InvalidUtf8MfaCiphertext,
                    _ => ByteString.CopyFrom(Enumerable.Repeat((byte)0xff, outcome == "short" ? 159 : 160).ToArray()),
                };
                response.Keys.Add(17, invalid);
                if (outcome != "short")
                    response.Keys.Add(18, exact);
                break;
            default:
                response.Keys.Add(outcome == "key ID" ? 128u : 17u, exact);
                break;
        }
        using var remote = new Reply(AccountsPath + "ListMfaKeys", new Account.ListMfaKeysRequest(), response,
            expectAuthorization: true, grpcStatus: outcome == "transport" ? 13 : 0);
        using var client = remote.CreateClient(authenticated: true);
        var pending = client.ListMfaKeysAsync(OriginalMfaSvrKey());
        if (outcome is "key ID" or "transport")
        {
            await CheckOriginalMfaFailure(pending, null, outcome, "MFA key ID is out of range.");
            return;
        }
        var keys = await pending;
        CollectionAssert.AreEqual(response.Keys.Keys.Order().ToArray(), keys.Select(key => key.Id.Value).ToArray());
        foreach (var key in keys)
        {
            var expectedKind = key.Id.Value == 17 ? outcome switch
            {
                "types" => MfaKeyKind.WebAuthn,
                "unknown" or "unspecified" => MfaKeyKind.Unknown,
                _ => MfaKeyKind.Totp,
            } : MfaKeyKind.Totp;
            Assert.AreEqual(expectedKind, key.Kind);
            if (key.Id.Value == 17 && outcome is "unreadable" or "null name" or "invalid UTF8" or "short")
            {
                Assert.IsNull(key.Metadata);
                if (outcome == "short")
                    Assert.IsInstanceOfType<ArgumentException>(key.MetadataError);
                else
                {
                    var error = Assert.IsInstanceOfType<CryptographicException>(key.MetadataError);
                    Assert.AreEqual(outcome == "unreadable" ? "Invalid MFA metadata authentication tag." : "Invalid MFA metadata plaintext.", error.Message);
                }
            }
            else
            {
                Assert.IsNull(key.MetadataError);
                Assert.IsNotNull(key.Metadata);
                Assert.AreEqual("Work laptop", key.Metadata.Name);
                Assert.AreEqual(1_782_484_792_000ul, key.Metadata.CreatedAtMilliseconds);
            }
        }
        Assert.AreEqual(1, remote.Calls);
    }

    /// <summary>Checks the original metadata update and key removal requests and every original failure.</summary>
    [TestMethod]
    [DataRow(false, "success")]
    [DataRow(false, "not found")]
    [DataRow(false, "missing")]
    [DataRow(false, "transport")]
    [DataRow(true, "success")]
    [DataRow(true, "transport")]
    public async Task OriginalGrpcMfaKeyChanges(bool remove, string outcome)
    {
        uint id = outcome == "not found" ? 100u : 17u;
        var update = outcome switch
        {
            "success" => new Account.SetMfaKeyMetadataResponse { Success = new() },
            "not found" => new Account.SetMfaKeyMetadataResponse { KeyNotFound = new() },
            _ => new Account.SetMfaKeyMetadataResponse(),
        };
        int grpcStatus = outcome == "transport" ? 13 : 0;
        using var remote = remove
            ? new Reply(AccountsPath + "RemoveMfaKey", new Account.RemoveMfaKeyRequest { KeyId = id }, new Account.RemoveMfaKeyResponse(),
                expectAuthorization: true, grpcStatus: grpcStatus)
            : new Reply(AccountsPath + "SetMfaKeyMetadata", new Account.SetMfaKeyMetadataRequest { KeyId = id, MetadataCiphertext = MfaCiphertext },
                update, expectAuthorization: true, grpcStatus: grpcStatus);
        using var client = remote.CreateClient(authenticated: true);
        var pending = remove ? client.RemoveMfaKeyAsync(new MfaKeyId(id)) :
            client.SetMfaKeyMetadataAsync(new MfaKeyId(id), OriginalMfaMetadata(), OriginalMfaSvrKey(), MfaIv, CancellationToken.None);
        if (outcome == "success")
            await pending;
        else
            await CheckOriginalMfaFailure(pending, outcome == "not found" ? MfaFailure.KeyNotFound : null, outcome,
                "Missing MFA metadata update response.");
        Assert.AreEqual(1, remote.Calls);
    }

    private static MfaMetadata OriginalMfaMetadata() => new("Work laptop", 1_782_484_792_000);
    private static SvrKey OriginalMfaSvrKey() => new(Enumerable.Repeat((byte)0x42, 32).ToArray());

    private static async Task CheckOriginalMfaFailure(Task pending, MfaFailure? reason, string outcome, string message)
    {
        if (reason is { } explicitFailure)
            Assert.AreEqual(explicitFailure, (await Assert.ThrowsExactlyAsync<MfaException>(() => pending)).Reason);
        else if (outcome == "transport")
        {
            var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(() => pending);
            Assert.AreEqual(13, error.StatusCode);
            Assert.AreEqual(ChatFailureKind.Transport, error.Kind);
        }
        else
            Assert.AreEqual(message, (await Assert.ThrowsExactlyAsync<InvalidDataException>(() => pending)).Message);
    }
}
