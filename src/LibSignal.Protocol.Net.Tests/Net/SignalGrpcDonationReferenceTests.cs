// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/{donations,one_time_donations}.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Donations = LibSignal.Net.Grpc.Donations;
using Errors = LibSignal.Net.Grpc.Errors;
using Purchase = LibSignal.Net.Grpc.Purchase;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Checks ordered permit issuance and the five invalid response fixtures.</summary>
    [TestMethod]
    [DataRow("success", null)]
    [DataRow("empty", null)]
    [DataRow("wrong issuer", "Invalid endorsement issuance proof.")]
    [DataRow("wrong count", "Wrong number of points for this endorsement batch.")]
    [DataRow("too far", "Invalid donation permit expiration.")]
    [DataRow("unaligned", "Invalid donation permit expiration.")]
    public async Task OriginalDonationPermits(string scenario, string? verificationError)
    {
        const ulong now = 1782835609;
        const ulong day = 86400;
        var server = ServerSecretParams.Generate(DonationFixtureBytes(1));
        var publicParameters = server.GetPublicParams();
        var context = DonationPermitRequestContext.Create(3, DonationFixtureBytes(2));
        ulong expiration = DonationPermitResponse.DefaultExpiration(now);
        var issuingKey = DonationPermitDerivedKeyPair.ForExpiration(scenario switch
        {
            "too far" => now / day * day + 9 * day,
            "unaligned" => expiration + 1,
            _ => expiration,
        }, scenario == "wrong issuer" ? ServerSecretParams.Generate(DonationFixtureBytes(4)) : server);
        var issued = DonationPermitResponse.Issue(scenario == "wrong count"
            ? DonationPermitRequestContext.Create(2, DonationFixtureBytes(2)).Request : context.Request,
            issuingKey, DonationFixtureBytes(3));
        var request = new Donations.CreateDonationPermitsRequest
        {
            DonationPermitsRequest = ByteString.CopyFrom(context.Request.Serialize()),
        };
        var response = new Donations.CreateDonationPermitsResponse
        {
            DonationPermitsResponse = scenario == "empty" ? ByteString.Empty : ByteString.CopyFrom(issued.Serialize()),
        };
        using var fake = new Reply("/org.signal.chat.donations.Donations/CreateDonationPermits", request, response, expectAuthorization: true);
        using var client = fake.CreateClient(new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds((long)now)), authenticated: true);
        if (scenario == "success")
        {
            var expected = context.Receive(issued, publicParameters.GetEndorsementPublicKey(), now);
            var actual = await client.CreateDonationPermitsAsync(context, publicParameters);
            Assert.HasCount(3, actual);
            for (int i = 0; i < expected.Length; i++)
                CollectionAssert.AreEqual(expected[i].Serialize(), actual[i].Serialize());
        }
        else
        {
            var error = await Assert.ThrowsExactlyAsync<InvalidDataException>(() => client.CreateDonationPermitsAsync(context, publicParameters));
            Assert.AreEqual("The donation permit response is invalid.", error.Message);
            if (scenario == "empty")
                Assert.IsInstanceOfType<FormatException>(error.InnerException);
            else
            {
                var invalid = Assert.IsInstanceOfType<CryptographicException>(error.InnerException);
                Assert.AreEqual(verificationError, invalid.Message);
            }
        }
        Assert.AreEqual(1, fake.Calls);
    }

    /// <summary>Checks each original payment method, both boost levels and both service errors.</summary>
    [TestMethod]
    [DataRow("USD", StripeBoostLevel.OneTime, Purchase.PaymentMethod.Card, null)]
    [DataRow("USD", StripeBoostLevel.OneTime, Purchase.PaymentMethod.SepaDebit, null)]
    [DataRow("USD", StripeBoostLevel.OneTime, Purchase.PaymentMethod.Ideal, null)]
    [DataRow("USD", StripeBoostLevel.GiftDonation, Purchase.PaymentMethod.Card, null)]
    [DataRow("not a real currency", StripeBoostLevel.GiftDonation, Purchase.PaymentMethod.Card, StripeBoostError.InvalidSelection)]
    [DataRow("USD", StripeBoostLevel.GiftDonation, Purchase.PaymentMethod.Card, StripeBoostError.InvalidDonationPermit)]
    public async Task OriginalStripeBoost(string currency, StripeBoostLevel level, Purchase.PaymentMethod method, StripeBoostError? failure)
    {
        const ulong now = 1600000000;
        var server = ServerSecretParams.Generate(DonationFixtureBytes(0x42));
        var context = DonationPermitRequestContext.Create(1, DonationFixtureBytes(0x53));
        var issuingKey = DonationPermitDerivedKeyPair.ForExpiration(DonationPermitResponse.DefaultExpiration(now), server);
        var issued = DonationPermitResponse.Issue(context.Request, issuingKey, DonationFixtureBytes(0x64));
        var permit = context.Receive(issued, server.GetPublicParams().GetEndorsementPublicKey(), now).Single();
        var request = new Purchase.CreateStripeBoostRequest
        {
            Currency = currency, Amount = 123, Level = level == StripeBoostLevel.OneTime ? 1UL : 100UL,
            PaymentMethod = method, DonationPermit = ByteString.CopyFrom(permit.Serialize()),
        };
        var response = failure switch
        {
            StripeBoostError.InvalidSelection => new Purchase.CreateStripeBoostResponse { InvalidSelection = new Errors.FailedPrecondition() },
            StripeBoostError.InvalidDonationPermit => new Purchase.CreateStripeBoostResponse { PermitRejected = new Errors.FailedZkAuthentication() },
            _ => new Purchase.CreateStripeBoostResponse { ClientSecret = "token" },
        };
        using var fake = new Reply("/org.signal.chat.purchase.OneTimeDonations/CreateStripeBoost", request, response, expectAuthorization: false);
        using var client = fake.CreateClient(authenticated: true);
        if (failure is null)
            Assert.AreEqual("token", await client.CreateStripeBoostAsync(currency, 123, level, method, permit));
        else
            Assert.AreEqual(failure.Value, (await Assert.ThrowsExactlyAsync<SignalServiceException<StripeBoostError>>(
                () => client.CreateStripeBoostAsync(currency, 123, level, method, permit))).Error);
        Assert.AreEqual(1, fake.Calls);
    }

    private static byte[] DonationFixtureBytes(byte value, int count = 32) => Enumerable.Repeat(value, count).ToArray();
}
