// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs and rust/net/chat/src/grpc/{credentials,devices,donations,keys,login_purchase,
// one_time_donations,payments,provisioning,remote_configuration,stickers,subscriptions,usernames}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Provisioning;
using LibSignal.Usernames;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Attachments = LibSignal.Net.Grpc.Attachments;
using Common = LibSignal.Net.Grpc.Common;
using Account = LibSignal.Net.Grpc.Account;
using Credentials = LibSignal.Net.Grpc.Credentials;
using Device = LibSignal.Net.Grpc.Device;
using Donations = LibSignal.Net.Grpc.Donations;
using Errors = LibSignal.Net.Grpc.Errors;
using Keys = LibSignal.Net.Grpc.Keys;
using Messages = LibSignal.Net.Grpc.Messages;
using Payments = LibSignal.Net.Grpc.Payments;
using ProvisioningRpc = LibSignal.Net.Grpc.Provisioning;
using Purchase = LibSignal.Net.Grpc.Purchase;
using Remote = LibSignal.Net.Grpc.RemoteConfiguration;
using Requirements = LibSignal.Net.Grpc.Require;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks the typed Signal gRPC entry points against local service replies.</summary>
[TestClass]
public sealed partial class SignalGrpcServiceTests
{
    private static readonly Lazy<ByteString> EncodedKemKey = new(
        () => ByteString.CopyFrom(KemKeyPair.Generate(KemKeyType.MlKem1024).PublicKey.Serialize()));

    private static readonly FileDescriptor[] DescriptorFiles =
    [
        LibSignal.Net.Grpc.KeyTransparencyService.KeyTransparencyServiceReflection.Descriptor,
        LibSignal.Net.Grpc.Account.AccountReflection.Descriptor,
        LibSignal.Net.Grpc.Attachments.AttachmentsReflection.Descriptor,
        LibSignal.Net.Grpc.Backups.BackupsReflection.Descriptor,
        LibSignal.Net.Grpc.CallQuality.CallQualityReflection.Descriptor,
        LibSignal.Net.Grpc.Calling.CallingReflection.Descriptor,
        LibSignal.Net.Grpc.Challenge.ChallengeReflection.Descriptor,
        LibSignal.Net.Grpc.Credentials.CredentialsReflection.Descriptor,
        LibSignal.Net.Grpc.Device.DeviceReflection.Descriptor,
        LibSignal.Net.Grpc.Donations.DonationsReflection.Descriptor,
        LibSignal.Net.Grpc.Keys.KeysReflection.Descriptor,
        LibSignal.Net.Grpc.Purchase.LoginPurchaseReflection.Descriptor,
        LibSignal.Net.Grpc.Messages.MessagesReflection.Descriptor,
        LibSignal.Net.Grpc.Purchase.OneTimeDonationsReflection.Descriptor,
        LibSignal.Net.Grpc.Payments.PaymentsReflection.Descriptor,
        LibSignal.Net.Grpc.Purchase.ProductConfigurationReflection.Descriptor,
        LibSignal.Net.Grpc.Profile.ProfileReflection.Descriptor,
        LibSignal.Net.Grpc.Provisioning.ProvisioningReflection.Descriptor,
        LibSignal.Net.Grpc.RemoteConfiguration.RemoteConfigurationReflection.Descriptor,
        LibSignal.Net.Grpc.Purchase.SubscriptionsReflection.Descriptor,
    ];

    private static readonly IReadOnlyDictionary<string, string> RenamedMethods = new Dictionary<string, string>
    {
        ["Accounts.GetCapabilities"] = "GetAccountCapabilitiesAsync",
        ["AccountsAnonymous.GetCapabilities"] = "GetAnonymousAccountCapabilitiesAsync",
        ["Attachments.GetUploadForm"] = "GetAttachmentUploadFormAsync",
        ["Backups.RedeemReceipt"] = "RedeemBackupReceiptAsync",
        ["BackupsAnonymous.GetUploadForm"] = "GetBackupUploadFormAsync",
        ["Donations.RedeemReceipt"] = "RedeemDonationReceiptAsync",
        ["KeysAnonymous.GetPreKeys"] = "GetAnonymousPreKeysAsync",
        ["ProductConfiguration.GetConfiguration"] = "GetPurchaseProductConfigurationAsync",
        ["ProfileAnonymous.GetProfile"] = "GetAnonymousProfileAsync",
        ["RemoteConfiguration.GetConfiguration"] = "GetRemoteConfigurationAsync",
    };

    private static IEnumerable<MethodDescriptor> UnaryDescriptors => DescriptorFiles.SelectMany(file => file.Services)
        .SelectMany(service => service.Methods).Where(method => !method.IsClientStreaming && !method.IsServerStreaming);

    /// <summary>Enumerates unary methods in the Signal service descriptors.</summary>
    public static IEnumerable<object[]> UnaryMethods => UnaryDescriptors.Select(method => new object[] { method.FullName });

    /// <summary>Checks the path, authentication, response and status of each typed unary call over TLS.</summary>
    [TestMethod]
    [DynamicData(nameof(UnaryMethods))]
    public async Task UnaryMethodUsesDescriptor(string fullName)
    {
        MethodDescriptor descriptor = UnaryDescriptors.Single(method => method.FullName == fullName);
        string name = RenamedMethods.GetValueOrDefault(descriptor.Service.Name + "." + descriptor.Name, descriptor.Name + "Async");
        IMessage request = descriptor.InputType.Parser.ParseFrom(Array.Empty<byte>());
        IMessage response = descriptor.OutputType.Parser.ParseFrom(Array.Empty<byte>());
        bool authenticated = descriptor.Service.GetOptions()?.GetExtension(Requirements.RequireExtensions.Auth) !=
            Requirements.Auth.OnlyAnonymous;
        using var fake = new Reply($"/{descriptor.Service.FullName}/{descriptor.Name}", request, response,
            expectAuthorization: authenticated);
        using var rejected = new Reply(fake.Path, request, response, expectAuthorization: authenticated, streamReplies: [], grpcStatus: 16);
        await using var server = await LoopbackGrpcService.StartAsync(fake, rejected);
        using var client = server.CreateClient(authenticated: true);
        var method = typeof(SignalGrpcClient).GetMethod(name, [descriptor.InputType.ClrType, typeof(CancellationToken)]);
        Assert.IsNotNull(method);
        Assert.AreEqual(typeof(Task<>).MakeGenericType(descriptor.OutputType.ClrType), method.ReturnType);
        var task = (Task)method.Invoke(client, [request, CancellationToken.None])!;
        await task;
        Assert.AreEqual(response, method.ReturnType.GetProperty("Result")!.GetValue(task));
        var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(async () =>
            await (Task)method.Invoke(client, [request, CancellationToken.None])!);
        Assert.AreEqual(16, error.StatusCode);
        Assert.AreEqual(1, fake.Calls);
        Assert.AreEqual(1, rejected.Calls);
    }

    /// <summary>Encodes the reported account, network-order message GUID and optional spam token.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ReportsMessage(bool hasToken)
    {
        var source = new Aci(new Guid("9d0652a3-dcc3-4d11-975f-74d61598733f"));
        var guid = new Guid("bd4b6e1e-1f2e-4a3c-9d6f-8e0a7c5b4d3e");
        byte[] token = hasToken ? "token"u8.ToArray() : [];
        using var fake = new Reply("/org.signal.chat.messages.Messages/ReportMessage", new Messages.ReportMessageRequest
        {
            SourceServiceIdentifier = ChatConnection.ToGrpcServiceId(source.ToServiceId()),
            MessageGuid = ByteString.CopyFrom(Convert.FromHexString("bd4b6e1e1f2e4a3c9d6f8e0a7c5b4d3e")),
            ReportSpamToken = ByteString.CopyFrom(token),
        }, new Messages.ReportMessageResponse(), expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        await client.ReportMessageAsync(source, guid, token);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Distinguishes unchanged badges, a catalog, a missing catalog and a missing response.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task BadgeResponseVariants(int scenario)
    {
        ByteString etag = ByteString.CopyFromUtf8("previous");
        var response = new Remote.GetBadgesResponse();
        switch (scenario)
        {
            case 1:
            case 2:
                response.EtagMatched = scenario == 1;
                break;
            case 3:
                response.TaggedBadges = new Remote.TaggedBadges { Etag = ByteString.CopyFromUtf8("next") };
                break;
            case 4:
                response.TaggedBadges = new Remote.TaggedBadges { Etag = ByteString.CopyFromUtf8("next"), Badges = new Remote.Badges() };
                response.TaggedBadges.Badges.Badges_.Add("test", new LibSignal.Net.Grpc.Common.Badge());
                break;
        }
        using var fake = new Reply("/org.signal.chat.remoteconfiguration.RemoteConfiguration/GetBadges",
            new Remote.GetBadgesRequest { Etag = etag }, response);
        using var client = fake.CreateClient();
        if (scenario is 0 or 3)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetBadgesAsync(etag.Memory));
        else if (scenario is 1 or 2)
            Assert.IsNull(await client.GetBadgesAsync(etag.Memory));
        else
        {
            var result = await client.GetBadgesAsync(etag.Memory);
            Assert.IsNotNull(result);
            CollectionAssert.AreEqual(new[] { "test" }, result.Entries.Keys.ToArray());
            Assert.AreEqual("next", result.ETag.ToStringUtf8());
        }
    }

    /// <summary>Fetches a complete badge catalog without an entity tag and handles a conditional match.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task BadgeCatalog(bool matched)
    {
        var request = new Remote.GetBadgesRequest();
        var response = new Remote.GetBadgesResponse();
        var badges = new Dictionary<string, Common.Badge>();
        if (matched)
        {
            request.Etag = ByteString.CopyFromUtf8("Hello! Etag here.");
            response.EtagMatched = true;
        }
        else
        {
            for (int index = 0; index < 2; index++)
            {
                string suffix = index == 0 ? "" : "1";
                string id = $"badge{index}";
                var badge = new Common.Badge
                {
                    Id = id, Category = $"other{suffix}", Name = $"Badgey McBadgeface{suffix}", Description = $"Mushroom! Mushroom!{suffix}",
                    Svg = $"badge{suffix}.eps",
                    Sprites6 = { Enumerable.Range(1, 6).Select(sprite => $"sprite{sprite}{suffix}") },
                    Svgs =
                    {
                        new Common.BadgeSvg { Light = $"light-0{suffix}.ps.gz", Dark = $"dark-0{suffix}.ai" },
                        new Common.BadgeSvg { Light = $"light-1{suffix}.pdf", Dark = $"dark-1{suffix}.hvif" },
                    },
                };
                badges.Add(id, badge);
            }
            var catalog = new Remote.Badges();
            catalog.Badges_.Add(badges);
            response.TaggedBadges = new Remote.TaggedBadges { Etag = ByteString.CopyFromUtf8("I'm a happy etag!"), Badges = catalog };
        }
        using var fake = new Reply("/org.signal.chat.remoteconfiguration.RemoteConfiguration/GetBadges", request, response);
        using var client = fake.CreateClient();
        var result = await client.GetBadgesAsync(request.Etag.Memory);
        if (matched)
            Assert.IsNull(result);
        else
        {
            Assert.IsNotNull(result);
            Assert.AreEqual("I'm a happy etag!", result.ETag.ToStringUtf8());
            Assert.HasCount(2, result.Entries);
            foreach (var (id, badge) in badges)
                Assert.AreEqual(badge, result.Entries[id]);
        }
    }

    /// <summary>Converts known credential match outcomes and rejects unspecified and unknown values.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task SvrCredentialMatchVariants(int outcome)
    {
        var request = new Credentials.CheckSvrCredentialsRequest { Number = "+12025550123", Passwords = { "user:password" } };
        var response = new Credentials.CheckSvrCredentialsResponse
        {
            Matches = { { "user:password", (Credentials.AuthCheckResult)outcome } },
        };
        using var fake = new Reply("/org.signal.chat.credentials.CredentialsAnonymous/CheckSvrCredentials", request, response);
        using var client = fake.CreateClient();
        if (outcome is 0 or 4)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.CheckSvrCredentialsAsync(request.Number, request.Passwords));
        else
            Assert.AreEqual((Credentials.AuthCheckResult)outcome,
                (await client.CheckSvrCredentialsAsync(request.Number, request.Passwords))["user:password"]);
    }

    /// <summary>Sends all four candidate credentials and preserves the three independent match results.</summary>
    [TestMethod]
    public async Task ChecksSvrCredentialMap()
    {
        var request = new Credentials.CheckSvrCredentialsRequest { Number = "+15555551234", Passwords = { "a:b", "c:d", "e:f", "g:h" } };
        var response = new Credentials.CheckSvrCredentialsResponse
        {
            Matches = { { "match", Credentials.AuthCheckResult.Match }, { "no_match", Credentials.AuthCheckResult.NoMatch },
                { "invalid", Credentials.AuthCheckResult.Invalid } },
        };
        using var fake = new Reply("/org.signal.chat.credentials.CredentialsAnonymous/CheckSvrCredentials", request, response);
        using var client = fake.CreateClient();
        var matches = await client.CheckSvrCredentialsAsync(request.Number, request.Passwords);
        Assert.HasCount(3, matches);
        foreach (var (credential, verdict) in response.Matches)
            Assert.AreEqual(verdict, matches[credential]);
    }

    /// <summary>Preserves the timestamp, currency order and all conversion values returned by the payments service.</summary>
    [TestMethod]
    public async Task CurrencyConversionsCatalog()
    {
        const ulong timestamp = 1_782_835_609_203;
        var response = new Payments.GetCurrencyConversionsResponse { Timestamp = timestamp };
        foreach (string currency in new[] { "base1", "base2" })
            response.Currencies.Add(new Payments.GetCurrencyConversionsResponse.Types.CurrencyConversionEntity
            {
                Base = currency,
                Conversions = { { $"{currency}.one", $"{currency}.one_value" }, { $"{currency}.two", $"{currency}.two_value" } },
            });
        using var fake = new Reply("/org.signal.chat.payments.Payments/GetCurrencyConversions", new Payments.GetCurrencyConversionsRequest(), response);
        using var client = fake.CreateClient();
        var result = await client.GetCurrencyConversionsAsync();
        Assert.AreEqual(new Timestamp(timestamp), result.Timestamp);
        CollectionAssert.AreEqual(new[] { "base1", "base2" }, result.Currencies.Select(value => value.Base).ToArray());
        foreach (var currency in result.Currencies)
        {
            Assert.HasCount(2, currency.Conversions);
            Assert.AreEqual($"{currency.Base}.one_value", currency.Conversions[$"{currency.Base}.one"]);
            Assert.AreEqual($"{currency.Base}.two_value", currency.Conversions[$"{currency.Base}.two"]);
        }
    }

    /// <summary>Encodes badge visibility and converts the service's donation receipt result.</summary>
    [TestMethod]
    [DataRow(DonationBadgeVisibility.DoNotSet, 1)]
    [DataRow(DonationBadgeVisibility.SetVisible, 1)]
    [DataRow(DonationBadgeVisibility.SetPrimary, 1)]
    [DataRow(DonationBadgeVisibility.SetVisible, 2)]
    [DataRow(DonationBadgeVisibility.SetVisible, 3)]
    [DataRow(DonationBadgeVisibility.SetVisible, 0)]
    public async Task DonationRedemptionVariants(DonationBadgeVisibility visibility, int outcome)
    {
        var server = ServerSecretParams.Generate(DonationFixtureBytes((byte)'s'));
        var context = ReceiptCredentialRequestContext.Create(DonationFixtureBytes((byte)'r', 16), DonationFixtureBytes((byte)'r'));
        var presentation = context.Receive(server.GetPublicParams(),
            context.Request.Issue(server, 1771545600, 200, DonationFixtureBytes((byte)'i')))
            .Present(server.GetPublicParams(), DonationFixtureBytes((byte)'p'));
        var request = new Donations.RedeemReceiptRequest
        {
            ReceiptCredentialPresentation = ByteString.CopyFrom(presentation.Serialize()),
            Visible = visibility != DonationBadgeVisibility.DoNotSet,
            Primary = visibility == DonationBadgeVisibility.SetPrimary,
        };
        var response = new Donations.RedeemReceiptResponse();
        switch (outcome)
        {
            case 1:
                response.Success = new Empty();
                break;
            case 2:
                response.FailedAuthentication = new Errors.FailedZkAuthentication { Description = "bad!" };
                break;
            case 3:
                response.AlreadyRedeemed = new Errors.FailedPrecondition { Description = "taken" };
                break;
        }
        using var fake = new Reply("/org.signal.chat.donations.Donations/RedeemReceipt", request, response, expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        if (outcome == 1)
            await client.RedeemDonationReceiptAsync(presentation, visibility);
        else if (outcome == 0)
            Assert.AreEqual("Missing donation receipt result.", (await Assert.ThrowsExactlyAsync<InvalidDataException>(
                () => client.RedeemDonationReceiptAsync(presentation, visibility))).Message);
        else
            Assert.AreEqual(outcome == 2 ? DonationReceiptError.InvalidReceipt : DonationReceiptError.AlreadyRedeemed,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<DonationReceiptError>>(
                    () => client.RedeemDonationReceiptAsync(presentation, visibility))).Error);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Applies subscription receipt timestamp bounds and proof validation to the returned credential.</summary>
    [TestMethod]
    [DataRow(3, 0, true)]
    [DataRow(3, 1, false)]
    [DataRow(-3, 0, false)]
    [DataRow(91, 0, false)]
    [DataRow(0, 0, true)]
    public async Task SubscriptionReceiptExpiration(int days, int offset, bool accepted)
    {
        DateTimeOffset now = new(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);
        ulong expiration = checked((ulong)(new DateTimeOffset(now.Date, TimeSpan.Zero).AddDays(days).ToUnixTimeSeconds() + offset));
        var server = ServerSecretParams.Generate(new byte[32]);
        var context = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]);
        byte[] subscriberId = new byte[32];
        var request = new Purchase.GetReceiptCredentialRequest
        {
            SubscriberId = ByteString.CopyFrom(subscriberId),
            ReceiptCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        };
        var response = new Purchase.GetReceiptCredentialResponse
        {
            Success = new()
            {
                ReceiptCredentialResponse = ByteString.CopyFrom(context.Request.Issue(server, expiration, 200, new byte[32]).Serialize()),
            },
        };
        using var fake = new Reply("/org.signal.chat.purchase.Subscriptions/GetReceiptCredential", request, response);
        using var client = fake.CreateClient(new FakeTimeProvider(now));
        Task<ReceiptCredential> Receive() => client.GetSubscriptionReceiptCredentialAsync(subscriberId, context, server.GetPublicParams());
        if (accepted)
            Assert.AreEqual(expiration, (await Receive()).ExpirationTime);
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Receive);
    }

    /// <summary>Checks subscription and Login receipt errors, including the optional provider details.</summary>
    [TestMethod]
    [DataRow(false, "not found", ReceiptCredentialError.SubscriberNotFound)]
    [DataRow(false, "not paid", ReceiptCredentialError.NoPaidInvoice)]
    [DataRow(false, "already issued", ReceiptCredentialError.ReceiptAlreadyIssued)]
    [DataRow(false, "payment required", ReceiptCredentialError.PaymentRequired)]
    [DataRow(false, "charge failed", ReceiptCredentialError.PaymentRequired)]
    [DataRow(false, "unknown processor", null)]
    [DataRow(false, "unspecified processor", null)]
    [DataRow(false, "empty", null)]
    [DataRow(true, "not found", ReceiptCredentialError.PaymentNotFound)]
    [DataRow(true, "processing", ReceiptCredentialError.PaymentStillProcessing)]
    [DataRow(true, "already issued", ReceiptCredentialError.ReceiptAlreadyIssued)]
    [DataRow(true, "payment required", ReceiptCredentialError.PaymentRequired)]
    [DataRow(true, "charge failed", ReceiptCredentialError.PaymentRequired)]
    [DataRow(true, "unknown processor", null)]
    [DataRow(true, "unspecified processor", null)]
    [DataRow(true, "empty", null)]
    public async Task ReceiptServiceErrors(bool login, string scenario, ReceiptCredentialError? expected)
    {
        var server = ServerSecretParams.Generate(new byte[32]);
        var context = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]);
        var credentialRequest = ByteString.CopyFrom(context.Request.Serialize());
        var provider = scenario switch
        {
            "unknown processor" => (Purchase.PaymentProvider)999,
            "unspecified processor" => Purchase.PaymentProvider.Unknown,
            _ => Purchase.PaymentProvider.Stripe,
        };
        var chargeFailure = new Purchase.ChargeFailure
        {
            Processor = provider, Code = "declined", Message = "Declined", OutcomeType = "issuer_declined",
        };
        var paymentRequired = new Purchase.PaymentRequired { ChargeFailure = scenario == "payment required" ? null : chargeFailure };
        var loginRequest = new Purchase.CreateLoginReceiptCredentialRequest
        {
            Processor = Purchase.PaymentProvider.Stripe, PurchaseIdentifier = "purchase", ReceiptCredentialRequest = credentialRequest,
        };
        var subscriptionRequest = new Purchase.GetReceiptCredentialRequest
        {
            SubscriberId = ByteString.CopyFrom(new byte[32]), ReceiptCredentialRequest = credentialRequest,
        };
        var loginResponse = new Purchase.CreateLoginReceiptCredentialResponse();
        var subscriptionResponse = new Purchase.GetReceiptCredentialResponse();
        switch (scenario)
        {
            case "not found": loginResponse.PaymentNotFound = new(); subscriptionResponse.SubscriberNotFound = new(); break;
            case "processing": loginResponse.PaymentStillProcessing = new(); break;
            case "not paid": subscriptionResponse.NoPaidInvoice = new(); break;
            case "already issued": loginResponse.ReceiptAlreadyIssued = new(); subscriptionResponse.AlreadyRedeemed = new(); break;
            case "empty": break;
            default: loginResponse.PaymentRequired = paymentRequired; subscriptionResponse.PaymentRequired = paymentRequired; break;
        }

        using var fake = login
            ? new Reply("/org.signal.chat.purchase.LoginPurchase/CreateLoginReceiptCredential", loginRequest, loginResponse)
            : new Reply("/org.signal.chat.purchase.Subscriptions/GetReceiptCredential", subscriptionRequest, subscriptionResponse);
        using var client = fake.CreateClient();
        Task<ReceiptCredential> Receive() => login ? client.CreateLoginReceiptCredentialAsync(loginRequest.Processor,
            loginRequest.PurchaseIdentifier, context, server.GetPublicParams(), new Timestamp(0)) :
            client.GetSubscriptionReceiptCredentialAsync(subscriptionRequest.SubscriberId.Memory, context, server.GetPublicParams());
        if (expected is null)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Receive);
        else
        {
            var error = await Assert.ThrowsExactlyAsync<ReceiptCredentialException>(Receive);
            Assert.AreEqual(expected.Value, error.Error);
            Assert.AreEqual(scenario == "charge failed" ? chargeFailure : null, error.ChargeFailure);
        }
    }

    /// <summary>Requires the expected Login receipt level and expiry based on the purchase timestamp.</summary>
    [TestMethod]
    [DataRow(LoginReceiptLevel.Normal, 0, false, true)]
    [DataRow(LoginReceiptLevel.Normal, 7, false, true)]
    [DataRow(LoginReceiptLevel.Normal, 8, false, false)]
    [DataRow(LoginReceiptLevel.Sandbox, 0, false, true)]
    [DataRow(LoginReceiptLevel.Sandbox, -8, false, false)]
    [DataRow(LoginReceiptLevel.Sandbox, 0, true, false)]
    public async Task LoginReceiptExpiration(LoginReceiptLevel level, int expirationOffsetDays, bool wrongLevel, bool accepted)
    {
        var purchaseTime = new DateTimeOffset(2026, 12, 23, 0, 0, 0, TimeSpan.Zero);
        ulong expiration = (ulong)purchaseTime.AddDays((level == LoginReceiptLevel.Normal ? 5 * 366 : 2) +
            expirationOffsetDays).ToUnixTimeSeconds();
        var server = ServerSecretParams.Generate(new byte[32]);
        var context = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]);
        var request = new Purchase.CreateLoginReceiptCredentialRequest
        {
            Processor = Purchase.PaymentProvider.AppleAppStore, PurchaseIdentifier = "purchase",
            ReceiptCredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
        };
        var response = new Purchase.CreateLoginReceiptCredentialResponse
        {
            Result = new()
            {
                ReceiptCredentialResponse = ByteString.CopyFrom(context.Request.Issue(server, expiration,
                    wrongLevel ? 200 : (ulong)level, new byte[32]).Serialize()),
            },
        };
        using var fake = new Reply("/org.signal.chat.purchase.LoginPurchase/CreateLoginReceiptCredential", request, response);
        using var client = fake.CreateClient();
        Task<ReceiptCredential> Receive() => client.CreateLoginReceiptCredentialAsync(request.Processor,
            request.PurchaseIdentifier, context, server.GetPublicParams(), Timestamp.FromDateTimeOffset(purchaseTime), level);
        if (accepted)
            Assert.AreEqual(expiration, (await Receive()).ExpirationTime);
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Receive);
    }

    /// <summary>Checks sticker form count, order and manifest presence.</summary>
    [TestMethod]
    [DataRow(3, true)]
    [DataRow(2, true)]
    [DataRow(3, false)]
    public async Task StickerUploadForms(int formCount, bool manifestPresent)
    {
        var request = new Attachments.GetStickerUploadFormRequest { StickerCount = 3 };
        var response = new Attachments.GetStickerUploadFormResponse { PackId = "abcd" };
        response.StickerUploadForms.AddRange(Enumerable.Range(0, formCount).Select(index => Form($"k-{index}")));
        if (manifestPresent)
            response.ManifestUploadForm = Form("k-manifest");
        using var fake = new Reply("/org.signal.chat.attachments.Attachments/GetStickerUploadForm", request, response);
        using var client = fake.CreateClient();
        if (formCount != 3 || !manifestPresent)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetStickerUploadFormsAsync(3));
        else
        {
            var result = await client.GetStickerUploadFormsAsync(3);
            Assert.AreEqual("abcd", result.PackId);
            Assert.AreEqual(Form("k-manifest"), result.Manifest);
            CollectionAssert.AreEqual(new[] { Form("k-0"), Form("k-1"), Form("k-2") }, result.Stickers.ToArray());
        }

        static Common.S3UploadForm Form(string key) => new()
        {
            Key = key, Credential = "mellon", Acl = "644", Algorithm = "Sha5000", Date = "20260902T000000Z",
            Policy = "base64==", Signature = "a0b1c2d3e4f50617",
        };
    }

    /// <summary>Checks validated identifiers and encrypted metadata in the device listing.</summary>
    [TestMethod]
    [DataRow(1, 123, null)]
    [DataRow(127, 65535, null)]
    [DataRow(0, 123, "Invalid device ID.")]
    [DataRow(128, 123, "Invalid device ID.")]
    [DataRow(1, 65536, "Invalid registration ID.")]
    public async Task LinkedDeviceVariants(int id, int registrationId, string? error)
    {
        var wireDevice = new Device.GetDevicesResponse.Types.LinkedDevice
        {
            Id = (uint)id,
            RegistrationId = (uint)registrationId,
            Name = ByteString.CopyFromUtf8("encrypted name"),
            CreatedAtCiphertext = ByteString.CopyFromUtf8("encrypted time"),
            LastSeen = 1_715_636_551_000,
        };
        using var fake = new Reply("/org.signal.chat.device.Devices/GetDevices", new Device.GetDevicesRequest(),
            new Device.GetDevicesResponse { Devices = { wireDevice } });
        using var client = fake.CreateClient();
        if (error is not null)
            Assert.AreEqual(error, (await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetDevicesAsync())).Message);
        else
        {
            var linked = (await client.GetDevicesAsync()).Single();
            Assert.AreEqual(new DeviceId(id), linked.Id);
            Assert.AreEqual((ushort)registrationId, linked.RegistrationId);
            Assert.AreEqual(wireDevice.Name, linked.EncryptedName);
            Assert.AreEqual(wireDevice.CreatedAtCiphertext, linked.CreatedAtCiphertext);
            Assert.AreEqual(wireDevice.LastSeen, linked.LastSeen.EpochMilliseconds);
        }
    }

    /// <summary>Preserves the original device list count, order and encrypted metadata.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task LinkedDeviceList(int count)
    {
        var response = new Device.GetDevicesResponse();
        if (count >= 1)
            response.Devices.Add(new Device.GetDevicesResponse.Types.LinkedDevice
            {
                Id = 17, Name = ByteString.CopyFromUtf8("device 1"), LastSeen = 1_782_484_792_019, RegistrationId = 8,
                CreatedAtCiphertext = ByteString.CopyFromUtf8("shhhhhh"),
            });
        if (count >= 2)
            response.Devices.Add(new Device.GetDevicesResponse.Types.LinkedDevice
            {
                Id = 18, Name = ByteString.CopyFromUtf8("device 2"), LastSeen = 21_782_484_792_019, RegistrationId = 9,
                CreatedAtCiphertext = ByteString.CopyFromUtf8("shhhhhhhhh"),
            });
        using var fake = new Reply("/org.signal.chat.device.Devices/GetDevices", new Device.GetDevicesRequest(), response);
        using var client = fake.CreateClient();
        var result = await client.GetDevicesAsync();
        Assert.HasCount(count, result);
        for (int i = 0; i < count; i++)
        {
            var wire = response.Devices[i];
            Assert.AreEqual(new LinkedDevice(new DeviceId((int)wire.Id), wire.Name, new Timestamp(wire.LastSeen),
                (ushort)wire.RegistrationId, wire.CreatedAtCiphertext), result[i]);
        }
    }

    /// <summary>Distinguishes a missing target device from success and an absent response.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task SetDeviceNameVariants(int result)
    {
        var name = ByteString.CopyFromUtf8(result == 1 ? "TestEncryptedDeviceName" : "my name");
        var request = new Device.SetDeviceNameRequest { Id = 3, Name = name };
        var response = new Device.SetDeviceNameResponse();
        if (result == 1)
            response.Success = new Empty();
        if (result == 2)
            response.TargetDeviceNotFound = new Errors.NotFound();
        using var fake = new Reply("/org.signal.chat.device.Devices/SetDeviceName", request, response);
        using var client = fake.CreateClient();
        Task Rename() => client.SetDeviceNameAsync(new DeviceId(3), name.Memory);
        if (result == 0)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Rename);
        else if (result == 2)
            Assert.AreEqual(new DeviceId(3), (await Assert.ThrowsExactlyAsync<DeviceNotFoundException>(Rename)).Id);
        else
            await Rename();
    }

    /// <summary>Sends device capabilities as an ordered set.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task SetDeviceCapabilities(int scenario)
    {
        Common.DeviceCapability[] capabilities = scenario switch
        {
            0 => [Common.DeviceCapability.OptionalPhoneNumber, Common.DeviceCapability.UsernameChangeSyncMessage,
                Common.DeviceCapability.Storage, Common.DeviceCapability.SparsePostQuantumRatchet, Common.DeviceCapability.Transfer,
                Common.DeviceCapability.AttachmentBackfill, Common.DeviceCapability.AdminRemoveAndDelete, Common.DeviceCapability.ReplyPrivately,
                Common.DeviceCapability.ContactDelete],
            1 => [Common.DeviceCapability.SparsePostQuantumRatchet, Common.DeviceCapability.SparsePostQuantumRatchet],
            _ => [],
        };
        int[] encoded = scenario switch { 0 => [1, 2, 6, 7, 9, 10, 11, 12, 13], 1 => [7], _ => [] };
        using var fake = new Reply("/org.signal.chat.device.Devices/SetCapabilities",
            new Device.SetCapabilitiesRequest { Capabilities = { encoded.Select(value => (Common.DeviceCapability)value) } },
            new Device.SetCapabilitiesResponse());
        using var client = fake.CreateClient();
        await client.SetCapabilitiesAsync(capabilities);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks the full managed capability inventory against the original gRPC values.</summary>
    [TestMethod]
    public void DeviceCapabilityInventory()
    {
        var expected = new Dictionary<Common.DeviceCapability, int>
        {
            [Common.DeviceCapability.Unspecified] = 0,
            [Common.DeviceCapability.Storage] = 1,
            [Common.DeviceCapability.Transfer] = 2,
            [Common.DeviceCapability.AttachmentBackfill] = 6,
            [Common.DeviceCapability.SparsePostQuantumRatchet] = 7,
            [Common.DeviceCapability.UsernameChangeSyncMessage] = 9,
            [Common.DeviceCapability.OptionalPhoneNumber] = 10,
            [Common.DeviceCapability.ReplyPrivately] = 11,
            [Common.DeviceCapability.ContactDelete] = 12,
            [Common.DeviceCapability.AdminRemoveAndDelete] = 13,
        };
        CollectionAssert.AreEquivalent(expected.Keys.ToArray(), System.Enum.GetValues<Common.DeviceCapability>());
        foreach (var (capability, number) in expected)
            Assert.AreEqual(number, (int)capability);
    }

    /// <summary>Encodes the platform-specific push token oneof.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task PlatformPushTokens(bool apns)
    {
        string token = apns ? "test-apns-token" : "test-fcm-token";
        var request = new Device.SetPushTokenRequest();
        if (apns)
            request.ApnsTokenRequest = new() { ApnsToken = token };
        else
            request.FcmTokenRequest = new() { FcmToken = token };
        using var fake = new Reply("/org.signal.chat.device.Devices/SetPushToken", request, new Device.SetPushTokenResponse());
        using var client = fake.CreateClient();
        await (apns ? client.SetApnsPushTokenAsync(token) : client.SetFcmPushTokenAsync(token));
    }

    /// <summary>Sends the exact device password and accepts the empty success reply.</summary>
    [TestMethod]
    public async Task ChangesDevicePassword()
    {
        string password = new('p', 32);
        using var fake = new Reply("/org.signal.chat.device.Devices/ChangeDevicePassword",
            new Device.ChangeDevicePasswordRequest { NewPassword = password }, new Device.ChangeDevicePasswordResponse());
        using var client = fake.CreateClient();
        await client.ChangeDevicePasswordAsync(password);
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Sends each original device ID and accepts an empty success reply.</summary>
    [TestMethod]
    [DataRow(3)]
    [DataRow(100)]
    public async Task RemovesDevice(int id)
    {
        using var fake = new Reply("/org.signal.chat.device.Devices/RemoveDevice", new Device.RemoveDeviceRequest { Id = (uint)id },
            new Device.RemoveDeviceResponse());
        using var client = fake.CreateClient();
        await client.RemoveDeviceAsync(new DeviceId(id));
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Sends the empty clear-token request and accepts an empty reply.</summary>
    [TestMethod]
    public async Task ClearsPushToken()
    {
        using var fake = new Reply("/org.signal.chat.device.Devices/ClearPushToken", new Device.ClearPushTokenRequest(), new Device.ClearPushTokenResponse());
        using var client = fake.CreateClient();
        await client.ClearPushTokenAsync();
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks the confirmed link handle and method-specific username errors.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    public async Task ConfirmUsernameVariants(int result)
    {
        Username username = Username.Parse("moxie.01");
        ByteString hash = ByteString.CopyFrom(username.Hash());
        ByteString ciphertext = ByteString.CopyFromUtf8("fun encrypted username");
        Guid handle = Guid.Parse("61c101a5-04d8-4217-a6b9-a3f5c6e25b29");
        var response = new Account.ConfirmUsernameHashResponse();
        switch (result)
        {
            case 1:
            case 4:
                response.ConfirmedUsernameHash = new()
                {
                    UsernameLinkHandle = result == 1 ? ByteString.CopyFrom(handle.ToByteArray(bigEndian: true)) : ByteString.CopyFrom([1, 2, 3]),
                };
                break;
            case 2: response.ReservationNotFound = new Errors.FailedPrecondition(); break;
            case 3: response.UsernameNotAvailable = new Account.UsernameNotAvailable(); break;
        }
        using var fake = new Reply("/org.signal.chat.account.Accounts/ConfirmUsernameHash",
            new Account.ConfirmUsernameHashRequest(), response, message =>
            {
                var request = (Account.ConfirmUsernameHashRequest)message;
                Assert.AreEqual(hash, request.UsernameHash);
                Assert.AreEqual(ciphertext, request.UsernameCiphertext);
                Assert.IsTrue(Username.VerifyProof(request.ZkProof.Span, request.UsernameHash.Span));
            }, grpcStatus: result == 5 ? 13 : 0);
        using var client = fake.CreateClient();
        Task<Guid> Confirm() => client.ConfirmUsernameAsync(username, ciphertext.Memory);
        if (result == 1)
            Assert.AreEqual(handle, await Confirm());
        else if (result is 0 or 4)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Confirm);
        else if (result == 5)
            Assert.AreEqual(13, (await Assert.ThrowsExactlyAsync<SignalGrpcException>(Confirm)).StatusCode);
        else
            Assert.AreEqual(result == 2 ? UsernameMutationError.ReservationNotFound : UsernameMutationError.UsernameNotAvailable,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<UsernameMutationError>>(Confirm)).Error);
    }

    /// <summary>Preserves username candidate order and validates reserved hashes and error variants.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    public async Task ReserveUsernameVariants(int result)
    {
        ByteString first = ByteString.CopyFromUtf8(new string('.', 32));
        ByteString second = ByteString.CopyFromUtf8(new string('+', 32));
        var request = new Account.ReserveUsernameHashRequest { UsernameHashes = { first, second } };
        var response = new Account.ReserveUsernameHashResponse();
        if (result == 1)
            response.UsernameHash = first;
        if (result == 2)
            response.UsernameNotAvailable = new Account.UsernameNotAvailable();
        if (result == 3)
            response.UsernameHash = ByteString.Empty;
        using var fake = new Reply("/org.signal.chat.account.Accounts/ReserveUsernameHash", request, response);
        using var client = fake.CreateClient();
        Task<ByteString> Reserve() => client.ReserveUsernameHashAsync([first.Memory, second.Memory]);
        if (result == 1)
            Assert.AreEqual(first, await Reserve());
        else if (result == 2)
            Assert.AreEqual(UsernameMutationError.UsernameNotAvailable,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<UsernameMutationError>>(Reserve)).Error);
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Reserve);
    }

    /// <summary>Validates returned key encodings, required signatures, device IDs and delivery order.</summary>
    [TestMethod]
    [DataRow("valid", null)]
    [DataRow("fingerprint absent", null)]
    [DataRow("missing optional EC key", null)]
    [DataRow("invalid identity", "Invalid public key in identityKey.")]
    [DataRow("invalid EC key", "Invalid public key in ecSignedPreKey.")]
    [DataRow("invalid one-time EC key", "Invalid public key in ecOneTimePreKey.")]
    [DataRow("invalid KEM key", "Invalid public key in kemPreKey.")]
    [DataRow("invalid device", "Invalid device ID.")]
    [DataRow("missing signed EC key", "Missing ecSignedPreKey.")]
    [DataRow("empty EC signature", "Empty ecSignedPreKey signature.")]
    [DataRow("negative EC key ID", "Invalid prekey ID.")]
    [DataRow("negative one-time key ID", "Invalid prekey ID.")]
    [DataRow("missing KEM key", "Missing kemPreKey.")]
    [DataRow("empty KEM signature", "Empty kemPreKey signature.")]
    [DataRow("negative KEM key ID", "Invalid prekey ID.")]
    [DataRow("invalid fingerprint", "Invalid unidentified access key fingerprint.")]
    public async Task PreKeyBundleVariants(string scenario, string? error)
    {
        var target = new Aci(Guid.Parse("aabbccdd-eeff-1234-5678-abcdef123456"));
        var curveKey = ByteString.CopyFrom(KeyPair.Generate().PublicKey.Serialize());
        var signed = new Common.EcSignedPreKey { KeyId = 123, PublicKey = curveKey, Signature = ByteString.CopyFrom([1]) };
        var oneTime = new Common.EcPreKey { KeyId = 124, PublicKey = curveKey };
        var kem = new Common.KemSignedPreKey { KeyId = 125, PublicKey = EncodedKemKey.Value, Signature = ByteString.CopyFrom([2]) };
        var bundle = new Keys.DevicePreKeyBundle
        {
            EcSignedPreKey = signed, EcOneTimePreKey = oneTime, KemPreKey = kem, RegistrationId = 42,
        };
        var payload = new Keys.AccountPreKeyBundles
        {
            IdentityKey = curveKey, DevicePreKeys = { { 2, bundle }, { 1, bundle.Clone() } },
            UnidentifiedAccessKeyFingerprint = ByteString.CopyFrom(new byte[32]), UnrestrictedUnidentifiedAccess = true,
        };
        switch (scenario)
        {
            case "fingerprint absent": payload.UnidentifiedAccessKeyFingerprint = ByteString.Empty; break;
            case "missing optional EC key": bundle.EcOneTimePreKey = null; break;
            case "invalid identity": payload.IdentityKey = ByteString.Empty; break;
            case "invalid EC key": signed.PublicKey = ByteString.Empty; break;
            case "invalid one-time EC key": oneTime.PublicKey = ByteString.Empty; break;
            case "invalid KEM key": kem.PublicKey = ByteString.Empty; break;
            case "invalid device": payload.DevicePreKeys[0] = bundle; break;
            case "missing signed EC key": bundle.EcSignedPreKey = null; break;
            case "empty EC signature": signed.Signature = ByteString.Empty; break;
            case "negative EC key ID": signed.KeyId = -1; break;
            case "negative one-time key ID": oneTime.KeyId = -1; break;
            case "missing KEM key": bundle.KemPreKey = null; break;
            case "empty KEM signature": kem.Signature = ByteString.Empty; break;
            case "negative KEM key ID": kem.KeyId = -1; break;
            case "invalid fingerprint": payload.UnidentifiedAccessKeyFingerprint = ByteString.CopyFrom([1]); break;
        }
        using var fake = new Reply("/org.signal.chat.keys.Keys/GetPreKeys",
            new Keys.GetPreKeysRequest { TargetIdentifier = ChatConnection.ToGrpcServiceId(target.ToServiceId()) },
            new Keys.GetPreKeysResponse { PreKeys = payload });
        using var client = fake.CreateClient();
        Task<AccountPreKeys> Fetch() => client.FetchPreKeysAsync(target.ToServiceId());
        if (error is not null)
            Assert.AreEqual(error, (await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch)).Message);
        else
        {
            AccountPreKeys parsed = await Fetch();
            CollectionAssert.AreEqual(new byte[] { 1, 2 }, parsed.Bundles.Select(entry => entry.DeviceId.Value).ToArray());
            Assert.AreEqual(scenario == "missing optional EC key", parsed.Bundles[1].PreKey is null);
            Assert.AreEqual(scenario == "fingerprint absent" ? null : payload.UnidentifiedAccessKeyFingerprint,
                parsed.UnidentifiedAccessKeyFingerprint);
            Assert.IsTrue(parsed.UnrestrictedUnidentifiedAccess);
            Assert.AreEqual(42U, parsed.Bundles[0].RegistrationId);
        }
    }

    /// <summary>Distinguishes authorization failure, missing devices and malformed anonymous prekey responses.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task AnonymousPreKeyFailure(int result)
    {
        ServiceId target = new Aci(Guid.Parse("aabbccdd-eeff-1234-5678-abcdef123456")).ToServiceId();
        var request = new Keys.GetPreKeysAnonymousRequest
        {
            Request = new Keys.GetPreKeysRequest { TargetIdentifier = ChatConnection.ToGrpcServiceId(target), DeviceId = 2 },
            UnrestrictedAccess = new Empty(),
        };
        var response = new Keys.GetPreKeysAnonymousResponse();
        if (result == 1)
            response.TargetNotFound = new Errors.NotFound();
        if (result == 2)
            response.FailedUnidentifiedAuthorization = new Errors.FailedUnidentifiedAuthorization();
        using var fake = new Reply("/org.signal.chat.keys.KeysAnonymous/GetPreKeys", request, response);
        using var client = fake.CreateClient();
        Task<AccountPreKeys> Fetch() => client.FetchAnonymousPreKeysAsync(target, SealedSendAuthorization.Unrestricted, new DeviceId(2));
        if (result == 0)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch);
        else
            Assert.AreEqual(result == 1 ? PreKeyFetchError.NotFound : PreKeyFetchError.Unauthorized,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<PreKeyFetchError>>(Fetch)).Error);
    }

    /// <summary>Checks provisioning public key presence, length and binding to the secondary device's QR code.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public async Task ProvisioningPublicKey(int result)
    {
        using var cipher = ProvisioningCipherV2.Generate(ProvisioningType.Link);
        var address = ByteString.CopyFrom(new byte[16]);
        var request = new ProvisioningRpc.GetProvisioningPublicKeyRequest { Address = address };
        var response = new ProvisioningRpc.GetProvisioningPublicKeyResponse();
        if (result is 1 or 4)
            response.PublicKey = ByteString.CopyFrom(cipher.GetPublicKey());
        if (result == 2)
            response.NotFound = new Errors.NotFound();
        if (result == 3)
            response.PublicKey = ByteString.Empty;
        using var fake = new Reply("/org.signal.chat.provisioning.Provisioning/GetProvisioningPublicKey", request, response);
        using var client = fake.CreateClient();
        byte[] expectedHash = cipher.GetPublicKeyHash();
        if (result == 4)
            expectedHash[0] ^= 1;
        Task<ByteString> Fetch() => client.GetProvisioningPublicKeyAsync(address.Memory, expectedHash);
        if (result == 1)
            Assert.AreEqual(response.PublicKey, await Fetch());
        else if (result is 0 or 3)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch);
        else
            Assert.AreEqual(result == 2 ? ProvisioningPeerError.AddressNotFound : ProvisioningPeerError.PublicKeyMismatch,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningPeerError>>(Fetch)).Error);
    }

    /// <summary>Distinguishes successful provisioning sends, missing sessions and malformed responses.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task SendProvisioningMessage(int result)
    {
        var address = ByteString.CopyFrom(new byte[16]);
        var payload = ByteString.CopyFromUtf8("encrypted envelope");
        var request = new ProvisioningRpc.SendProvisioningMessageRequest { Address = address, Message = payload };
        var response = new ProvisioningRpc.SendProvisioningMessageResponse();
        if (result == 1)
            response.Success = new Empty();
        if (result == 2)
            response.NotFound = new Errors.NotFound();
        using var fake = new Reply("/org.signal.chat.provisioning.Provisioning/SendProvisioningMessage", request, response);
        using var client = fake.CreateClient();
        Task Send() => client.SendProvisioningMessageAsync(address.Memory, payload.Memory);
        if (result == 1)
            await Send();
        else if (result == 0)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Send);
        else
            Assert.AreEqual(ProvisioningPeerError.AddressNotFound,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningPeerError>>(Send)).Error);
    }

    /// <summary>Keeps device credentials off anonymous service requests on a client configured with credentials.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task AuthenticationFollowsServiceDescriptor(bool anonymous)
    {
        using var fake = anonymous
            ? new Reply("/org.signal.chat.credentials.CredentialsAnonymous/CheckSvrCredentials",
                new Credentials.CheckSvrCredentialsRequest(), new Credentials.CheckSvrCredentialsResponse(), expectAuthorization: false)
            : new Reply("/org.signal.chat.device.Devices/GetDevices", new Device.GetDevicesRequest(),
                new Device.GetDevicesResponse(), expectAuthorization: true);
        using var client = fake.CreateClient(authenticated: true);
        if (anonymous)
            await client.CheckSvrCredentialsAsync(new Credentials.CheckSvrCredentialsRequest());
        else
            await client.GetDevicesAsync(new Device.GetDevicesRequest());
    }

    private sealed class Reply(string path, IMessage expectedRequest, IMessage response, Action<IMessage>? validateRequest = null,
        bool? expectAuthorization = null, IReadOnlyList<IMessage>? streamReplies = null, string? streamClosure = null,
        int grpcStatus = 0, Func<IMessage, IReadOnlyList<IMessage>>? createReplies = null, int? closureAtCall = null,
        bool? expectGzip = null, bool gzip = false)
        : HttpMessageHandler
    {
        internal int Calls { get; private set; }
        internal string Path { get; } = path;

        internal SignalGrpcClient CreateClient(TimeProvider? clock = null, bool authenticated = false)
        {
            var headers = new Dictionary<string, string>();
            if (authenticated)
                headers.Add("authorization", "Basic dGVzdDp0ZXN0");
            return new SignalGrpcClient(new Uri("https://localhost"), new HttpMessageInvoker(this, disposeHandler: false), headers,
                new SignalNetworkOptions { TimeProvider = clock ?? TimeProvider.System }, ownsTransport: true);
        }

        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Assert.AreEqual(Path, request.RequestUri!.AbsolutePath);
            Assert.AreEqual(HttpMethod.Post, request.Method);
            Assert.AreEqual(HttpVersion.Version20, request.Version);
            if (expectAuthorization is { } sendAuthorization)
                Assert.AreEqual(sendAuthorization, request.Headers.Authorization is not null);
            if (expectGzip is { } offer)
            {
                bool offered = request.Headers.TryGetValues("grpc-accept-encoding", out var encodings);
                Assert.AreEqual(offer, offered);
                if (offered)
                    Assert.Contains("gzip", encodings!);
            }
            Assert.IsNotNull(request.Content);
            byte[] body = await request.Content.ReadAsByteArrayAsync(cancellationToken);
            Assert.AreEqual(0, body[0]);
            Assert.AreEqual(body.Length - 5, BinaryPrimitives.ReadInt32BigEndian(body.AsSpan(1, 4)));
            IReadOnlyList<IMessage>? generatedReplies = null;
            if (validateRequest is null && createReplies is null)
                CollectionAssert.AreEqual(expectedRequest.ToByteArray(), body[5..]);
            else
            {
                IMessage parsed = expectedRequest.Descriptor.Parser.ParseFrom(body[5..]);
                validateRequest?.Invoke(parsed);
                generatedReplies = createReplies?.Invoke(parsed);
            }

            using var output = new MemoryStream();
            foreach (IMessage reply in generatedReplies ?? streamReplies ?? [response])
            {
                byte[] payload = reply.ToByteArray();
                if (gzip)
                {
                    using var compressed = new MemoryStream();
                    using (var encoder = new GZipStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
                        encoder.Write(payload);
                    payload = compressed.ToArray();
                }
                var header = new byte[5];
                header[0] = gzip ? (byte)1 : (byte)0;
                BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(1), payload.Length);
                output.Write(header);
                output.Write(payload);
            }
            var httpResponse = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(output.ToArray()) };
            httpResponse.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            if (gzip)
                httpResponse.Headers.Add("grpc-encoding", "gzip");
            string? closure = closureAtCall is null || closureAtCall == Calls ? streamClosure : null;
            httpResponse.TrailingHeaders.Add("grpc-status", (closure is null ? grpcStatus : 10).ToString(
                System.Globalization.CultureInfo.InvariantCulture));
            if (closure is not null)
                httpResponse.TrailingHeaders.Add("grpc-status-details-bin", closure);
            return httpResponse;
        }
    }
}
