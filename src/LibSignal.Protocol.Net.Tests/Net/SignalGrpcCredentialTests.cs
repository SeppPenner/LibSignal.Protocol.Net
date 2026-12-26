// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/credentials.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Net.Grpc.Credentials;
using LibSignal.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Checks the full upstream delivery certificate and phone number matrix.</summary>
    [TestMethod]
    [DataRow("with phone number")]
    [DataRow("without phone number")]
    [DataRow("different phone number")]
    [DataRow("unknown local number")]
    [DataRow("unknown server number")]
    [DataRow("missing certificate")]
    [DataRow("malformed with number")]
    [DataRow("malformed without number")]
    [DataRow("disclosed number")]
    [DataRow("unexpected hidden number")]
    [DataRow("wrong account")]
    [DataRow("wrong device")]
    [DataRow("expires in exactly an hour")]
    [DataRow("expires within the hour")]
    [DataRow("untrusted")]
    [DataRow("untrusted with number")]
    public async Task OriginalSenderCertificates(string scenario)
    {
        var aci = new Aci(Guid.Parse("11111111-1111-1111-1111-111111111111"));
        var device = new DeviceId(2);
        const string number = "+16505550101";
        const ulong now = 1_577_836_800_000;
        const ulong later = 4_102_444_800_000;
        const ulong hour = now + 3_600_000;
        var trustedRoot = KeyPair.Generate();
        var untrustedRoot = KeyPair.Generate();
        string? knownNumber = scenario is "without phone number" or "unknown local number" or "expires in exactly an hour" ? null : number;
        ByteString withE164 = Issue(aci, device, number, later, trustedRoot);
        ByteString withoutE164 = Issue(aci, device, null, later, trustedRoot);
        switch (scenario)
        {
            case "without phone number":
            case "unknown server number":
                withE164 = ByteString.Empty;
                break;
            case "different phone number":
                withE164 = Issue(aci, device, "+16505550102", later, trustedRoot);
                break;
            case "missing certificate":
                withoutE164 = ByteString.Empty;
                break;
            case "malformed with number":
                withE164 = ByteString.CopyFromUtf8("not a certificate");
                break;
            case "malformed without number":
                withoutE164 = ByteString.CopyFromUtf8("not a certificate");
                break;
            case "disclosed number":
                withoutE164 = withE164;
                break;
            case "unexpected hidden number":
                withE164 = withoutE164;
                break;
            case "wrong account":
                withoutE164 = Issue(new Aci(Guid.Parse("22222222-2222-2222-2222-222222222222")), device, null, later, trustedRoot);
                break;
            case "wrong device":
                withoutE164 = Issue(aci, new DeviceId(3), null, later, trustedRoot);
                break;
            case "expires in exactly an hour":
                withE164 = ByteString.Empty;
                withoutE164 = Issue(aci, device, null, hour, trustedRoot);
                break;
            case "expires within the hour":
                withoutE164 = Issue(aci, device, null, hour - 1, trustedRoot);
                break;
            case "untrusted":
                withoutE164 = Issue(aci, device, null, later, untrustedRoot);
                break;
            case "untrusted with number":
                withE164 = Issue(aci, device, number, later, untrustedRoot);
                break;
        }

        using var remote = new Reply("/org.signal.chat.credentials.Credentials/GetDeliveryCertificate", new GetDeliveryCertificateRequest(),
            new GetDeliveryCertificateResponse { CertificateWithE164 = withE164, CertificateWithoutE164 = withoutE164 },
            expectAuthorization: true);
        using var client = remote.CreateClient(authenticated: true);
        Task<SenderCertificates> Fetch() => client.GetSenderCertificatesAsync(aci, device, knownNumber, [trustedRoot.PublicKey], new Timestamp(now));
        if (scenario is "with phone number" or "without phone number" or "expires in exactly an hour")
        {
            var actual = await Fetch();
            CollectionAssert.AreEqual(withoutE164.ToByteArray(), actual.WithoutPhoneNumber.Serialize());
            if (withE164.IsEmpty)
                Assert.IsNull(actual.WithPhoneNumber);
            else
                CollectionAssert.AreEqual(withE164.ToByteArray(), actual.WithPhoneNumber!.Serialize());
        }
        else if (scenario is "different phone number" or "unknown local number" or "unknown server number")
            await Assert.ThrowsExactlyAsync<SenderCertificatePhoneNumberMismatchException>(Fetch);
        else
            await Assert.ThrowsExactlyAsync<InvalidDataException>(Fetch);
        Assert.AreEqual(1, remote.Calls);

        static ByteString Issue(Aci address, DeviceId id, string? phone, ulong expiration, KeyPair root)
        {
            var signer = KeyPair.Generate();
            var server = ServerCertificate.Create(1, signer.PublicKey, root.PrivateKey);
            return ByteString.CopyFrom(SenderCertificate.Create(address.ToString(), phone, KeyPair.Generate().PublicKey,
                id, new Timestamp(expiration), server, signer.PrivateKey).Serialize());
        }
    }
}
