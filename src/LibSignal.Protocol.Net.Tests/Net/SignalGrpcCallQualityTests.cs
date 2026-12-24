// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/call_quality.rs (libsignal v0.110.0).

#nullable enable

using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Net.Grpc.CallQuality;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    /// <summary>Checks millisecond timestamps, optional fields and anonymous survey submission over HTTP/2.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task SubmitCallQualitySurvey(bool populated)
    {
        var request = new SubmitCallQualitySurveyRequest
        {
            StartTimestamp = 1785435216229,
            EndTimestamp = 1785435216300,
        };
        if (populated)
        {
            request.UserSatisfied = true;
            request.CallQualityIssues.Add(["dishonest", "untrustworthy", "duplicitous"]);
            request.AdditionalIssuesDescription = "Salamander vocalizations inaudible.";
            request.DebugLogUrl = "https://www.example.com/";
            request.CallType = "enigmatic";
            request.Success = true;
            request.CallEndReason = "Eaten by salamanders";
            request.ConnectionRttMedian = 1;
            request.AudioRttMedian = 2;
            request.VideoRttMedian = 3;
            request.AudioRecvJitterMedian = 4;
            request.VideoRecvJitterMedian = 5;
            request.AudioSendJitterMedian = 6;
            request.VideoSendJitterMedian = 7;
            request.AudioRecvPacketLossFraction = 8;
            request.VideoRecvPacketLossFraction = 9;
            request.AudioSendPacketLossFraction = 10;
            request.VideoSendPacketLossFraction = 3.640625f;
            request.CallTelemetry = ByteString.CopyFromUtf8("01010101");
            request.CallIdHash = ByteString.CopyFromUtf8("0xhexadecimal");
        }
        var response = new SubmitCallQualitySurveyResponse();
        using var fake = new Reply("/org.signal.chat.calling.quality.CallQuality/SubmitCallQualitySurvey",
            request.Clone(), response, expectAuthorization: false);
        await using var server = await LoopbackGrpcService.StartAsync(fake);
        using var client = server.CreateClient(authenticated: true);
        Assert.AreEqual(response, await client.SubmitCallQualitySurveyAsync(request));
        Assert.AreEqual(1, fake.Calls);
    }
}
