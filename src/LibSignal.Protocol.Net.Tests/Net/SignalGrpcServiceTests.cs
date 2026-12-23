// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc.rs and rust/net/chat/src/grpc/{credentials,donations,login_purchase,
// one_time_donations,payments,remote_configuration,subscriptions}.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Google.Protobuf.WellKnownTypes;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Attachments = LibSignal.Net.Grpc.Attachments;
using Common = LibSignal.Net.Grpc.Common;
using Credentials = LibSignal.Net.Grpc.Credentials;
using Donations = LibSignal.Net.Grpc.Donations;
using Errors = LibSignal.Net.Grpc.Errors;
using Purchase = LibSignal.Net.Grpc.Purchase;
using Remote = LibSignal.Net.Grpc.RemoteConfiguration;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Checks the typed Signal gRPC entry points against local service replies.</summary>
[TestClass]
public sealed class SignalGrpcServiceTests
{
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

    /// <summary>Checks the request type, wire path and response type of each typed unary call.</summary>
    [TestMethod]
    [DynamicData(nameof(UnaryMethods))]
    public async Task UnaryMethodUsesDescriptor(string fullName)
    {
        MethodDescriptor descriptor = UnaryDescriptors.Single(method => method.FullName == fullName);
        string name = RenamedMethods.GetValueOrDefault(descriptor.Service.Name + "." + descriptor.Name, descriptor.Name + "Async");
        IMessage request = descriptor.InputType.Parser.ParseFrom(Array.Empty<byte>());
        IMessage response = descriptor.OutputType.Parser.ParseFrom(Array.Empty<byte>());
        using var fake = new Reply($"/{descriptor.Service.FullName}/{descriptor.Name}", request, response);
        using var client = fake.CreateClient();
        var method = typeof(SignalGrpcClient).GetMethod(name, [descriptor.InputType.ClrType, typeof(CancellationToken)]);
        Assert.IsNotNull(method);
        Assert.AreEqual(typeof(Task<>).MakeGenericType(descriptor.OutputType.ClrType), method.ReturnType);
        var task = (Task)method.Invoke(client, [request, CancellationToken.None])!;
        await task;
        Assert.AreEqual(response, method.ReturnType.GetProperty("Result")!.GetValue(task));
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
        var server = ServerSecretParams.Generate(new byte[32]);
        var context = ReceiptCredentialRequestContext.Create(new byte[16], new byte[32]);
        var presentation = context.Receive(server.GetPublicParams(), context.Request.Issue(server, 86400, 2, new byte[32]))
            .Present(server.GetPublicParams(), new byte[32]);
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
                response.FailedAuthentication = new Errors.FailedZkAuthentication();
                break;
            case 3:
                response.AlreadyRedeemed = new Errors.FailedPrecondition();
                break;
        }
        using var fake = new Reply("/org.signal.chat.donations.Donations/RedeemReceipt", request, response);
        using var client = fake.CreateClient();
        if (outcome == 1)
            await client.RedeemDonationReceiptAsync(presentation, visibility);
        else if (outcome == 0)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.RedeemDonationReceiptAsync(presentation, visibility));
        else
            Assert.AreEqual(outcome == 2 ? DonationReceiptError.InvalidReceipt : DonationReceiptError.AlreadyRedeemed,
                (await Assert.ThrowsExactlyAsync<SignalServiceException<DonationReceiptError>>(
                    () => client.RedeemDonationReceiptAsync(presentation, visibility))).Error);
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

    /// <summary>Checks sticker form count, order and manifest presence.</summary>
    [TestMethod]
    [DataRow(3, true)]
    [DataRow(2, true)]
    [DataRow(3, false)]
    public async Task StickerUploadForms(int formCount, bool manifestPresent)
    {
        var request = new Attachments.GetStickerUploadFormRequest { StickerCount = 3 };
        var response = new Attachments.GetStickerUploadFormResponse { PackId = "abcd" };
        response.StickerUploadForms.AddRange(Enumerable.Range(0, formCount).Select(index => new Common.S3UploadForm { Key = $"k-{index}" }));
        if (manifestPresent)
            response.ManifestUploadForm = new Common.S3UploadForm { Key = "k-manifest" };
        using var fake = new Reply("/org.signal.chat.attachments.Attachments/GetStickerUploadForm", request, response);
        using var client = fake.CreateClient();
        if (formCount != 3 || !manifestPresent)
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.GetStickerUploadFormsAsync(3));
        else
        {
            var result = await client.GetStickerUploadFormsAsync(3);
            Assert.AreEqual("abcd", result.PackId);
            Assert.AreEqual("k-manifest", result.Manifest.Key);
            CollectionAssert.AreEqual(new[] { "k-0", "k-1", "k-2" }, result.Stickers.Select(form => form.Key).ToArray());
        }
    }

    private sealed class Reply(string path, IMessage expectedRequest, IMessage response) : HttpMessageHandler
    {
        internal int Calls { get; private set; }

        internal SignalGrpcClient CreateClient(TimeProvider? clock = null) => new(new Uri("https://localhost"),
            new HttpMessageInvoker(this, disposeHandler: false), new Dictionary<string, string>(),
            new SignalNetworkOptions { TimeProvider = clock ?? TimeProvider.System }, ownsTransport: true);

        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Assert.AreEqual(path, request.RequestUri!.AbsolutePath);
            Assert.AreEqual(HttpMethod.Post, request.Method);
            Assert.AreEqual(HttpVersion.Version20, request.Version);
            Assert.IsNotNull(request.Content);
            byte[] body = await request.Content.ReadAsByteArrayAsync(cancellationToken);
            Assert.AreEqual(0, body[0]);
            Assert.AreEqual(body.Length - 5, BinaryPrimitives.ReadInt32BigEndian(body.AsSpan(1, 4)));
            CollectionAssert.AreEqual(expectedRequest.ToByteArray(), body[5..]);

            byte[] output = new byte[5 + response.CalculateSize()];
            BinaryPrimitives.WriteInt32BigEndian(output.AsSpan(1), output.Length - 5);
            response.WriteTo(output.AsSpan(5));
            var httpResponse = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(output) };
            httpResponse.Content.Headers.ContentType = new MediaTypeHeaderValue("application/grpc");
            httpResponse.TrailingHeaders.Add("grpc-status", "0");
            return httpResponse;
        }
    }
}
