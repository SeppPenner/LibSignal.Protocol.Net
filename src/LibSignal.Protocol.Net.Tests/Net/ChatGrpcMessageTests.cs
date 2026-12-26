// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api.rs and rust/net/chat/src/grpc/messages.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Attachment = LibSignal.Net.Grpc.Attachments;
using Rpc = LibSignal.Net.Grpc.Messages;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string AuthMessages = "/org.signal.chat.messages.Messages/";
    private const string AnonymousMessages = "/org.signal.chat.messages.MessagesAnonymous/";
    private const ulong MessageTimestamp = 1700000000000;
    private static readonly ServiceId MessageAci = new Aci(new Guid("9d0652a3-dcc3-4d11-975f-74d61598733f")).ToServiceId();
    private static readonly ServiceId MessagePni = new Pni(new Guid("796abedb-ca4e-4f18-8803-1fde5b921f9f")).ToServiceId();
    private const string ReferenceGroupToken = "ABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABo5c+LAQAA";

    /// <summary>Checks the full serialized group send token used in upstream chat fixtures.</summary>
    [TestMethod]
    public void SerializedGroupSendToken()
    {
        var wire = new byte[33];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(wire.AsSpan(1), 16);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(wire.AsSpan(25), MessageTimestamp);
        var token = GroupSendFullToken.Deserialize(wire);
        Assert.AreEqual(MessageTimestamp, token.Expiration);
        CollectionAssert.AreEqual(Convert.FromBase64String(ReferenceGroupToken), token.Serialize());
    }

    /// <summary>Ports the authenticated single and sync send response matrices.</summary>
    [TestMethod]
    [DataRow(false, "success")]
    [DataRow(false, "missing")]
    [DataRow(false, "not found")]
    [DataRow(false, "mismatch")]
    [DataRow(false, "empty mismatch")]
    [DataRow(false, "challenge")]
    [DataRow(false, "unknown challenge")]
    [DataRow(true, "success")]
    [DataRow(true, "missing")]
    [DataRow(true, "not found")]
    [DataRow(true, "mismatch")]
    [DataRow(true, "empty mismatch")]
    [DataRow(true, "challenge")]
    [DataRow(true, "unknown challenge")]
    public async Task GrpcAuthenticatedChatSend(bool sync, string scenario)
    {
        var bundle = MessageBundle(Rpc.SendMessageType.PlaintextContent, [0xc0, 1, 2, 3, 0x80], [0xc0, 4, 5, 6, 0x80]);
        IMessage request = sync ? new Rpc.SendSyncMessageRequest { Urgent = true, Messages = bundle } :
            new Rpc.SendAuthenticatedSenderMessageRequest
            {
                Destination = ChatConnection.ToGrpcServiceId(MessagePni), Urgent = true, Messages = bundle,
            };
        var response = new Rpc.SendMessageAuthenticatedSenderResponse();
        switch (scenario)
        {
            case "success": response.Success = new(); break;
            case "not found": response.DestinationNotFound = new(); break;
            case "mismatch": response.MismatchedDevices = MessageMismatch(); break;
            case "empty mismatch": response.MismatchedDevices = new() { ServiceIdentifier = ChatConnection.ToGrpcServiceId(MessagePni) }; break;
            case "challenge":
            case "unknown challenge":
                response.ChallengeRequired = new() { Token = "abc", RetryAfterSeconds = 42 };
                response.ChallengeRequired.ChallengeOptions.AddRange(scenario == "challenge"
                    ? [Rpc.ChallengeRequired.Types.ChallengeType.PushChallenge, Rpc.ChallengeRequired.Types.ChallengeType.Captcha]
                    : [(Rpc.ChallengeRequired.Types.ChallengeType)5000]);
                break;
        }
        using var fake = new Reply(AuthMessages + (sync ? "SendSyncMessage" : "SendMessage"), request, response,
            decoded => Assert.AreEqual(request, decoded), expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        Task Send() => ChatConnection.SendSingleGrpcAsync(client, MessagePni, MessageTimestamp,
            [new(ChatEnvelopeType.PlaintextContent, new DeviceId(2), 22, new byte[] { 0xc0, 1, 2, 3, 0x80 }),
                new(ChatEnvelopeType.PlaintextContent, new DeviceId(3), 33, new byte[] { 0xc0, 4, 5, 6, 0x80 })],
            null, false, true, sync, default);
        switch (scenario)
        {
            case "success": await Send(); break;
            case "not found" when !sync:
                Assert.AreEqual(404, (await Assert.ThrowsExactlyAsync<ChatResponseException>(Send)).Response.StatusCode);
                break;
            case "mismatch":
                var mismatch = (await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send)).Accounts.Single();
                AssertOriginalMismatch(mismatch, MessagePni, [2, 3], [4, 5], [6, 7]);
                break;
            case "challenge":
                Assert.AreEqual(response.ChallengeRequired, (await Assert.ThrowsExactlyAsync<ChatChallengeException>(Send)).Challenge);
                break;
            default: await Assert.ThrowsExactlyAsync<InvalidDataException>(Send); break;
        }
    }

    /// <summary>Checks story, unidentified access key, unrestricted and group token send requests.</summary>
    [TestMethod]
    [DataRow("access", "success")]
    [DataRow("access", "missing")]
    [DataRow("access", "not found")]
    [DataRow("access", "mismatch")]
    [DataRow("access", "empty mismatch")]
    [DataRow("access", "unauthorized")]
    [DataRow("group", "success")]
    [DataRow("unrestricted", "success")]
    [DataRow("story", "success")]
    public async Task GrpcSealedChatSend(string authentication, string scenario)
    {
        var bundle = MessageBundle(Rpc.SendMessageType.UnidentifiedSender, [1, 2, 3], [4, 5, 6]);
        ServiceId account = authentication is "group" or "unrestricted" ? MessageAci : MessagePni;
        var destination = ChatConnection.ToGrpcServiceId(account);
        var request = new Rpc.SendSealedSenderMessageRequest { Destination = destination, Messages = bundle, Urgent = true };
        SealedSendAuthorization authorization;
        switch (authentication)
        {
            case "group":
                var token = GroupSendFullToken.Deserialize(Convert.FromBase64String(ReferenceGroupToken));
                request.GroupSendToken = ByteString.FromBase64(ReferenceGroupToken);
                authorization = SealedSendAuthorization.WithGroupToken(token);
                break;
            case "unrestricted":
                request.UnrestrictedAccess = new();
                authorization = SealedSendAuthorization.Unrestricted;
                break;
            case "story":
                authorization = SealedSendAuthorization.Story;
                break;
            default:
                byte[] key = Enumerable.Repeat((byte)0xa0, 16).ToArray();
                request.UnidentifiedAccessKey = ByteString.CopyFrom(key);
                authorization = SealedSendAuthorization.WithAccessKey(key);
                break;
        }
        var response = new Rpc.SendMessageResponse();
        switch (scenario)
        {
            case "success": response.Success = new(); break;
            case "not found": response.DestinationNotFound = new(); break;
            case "mismatch": response.MismatchedDevices = MessageMismatch(); break;
            case "empty mismatch": response.MismatchedDevices = new() { ServiceIdentifier = destination }; break;
            case "unauthorized": response.FailedUnidentifiedAuthorization = new() { Description = "too bad" }; break;
        }
        bool story = authentication == "story";
        IMessage expected = story
            ? new Rpc.SendStoryMessageRequest { Destination = destination, Messages = bundle, Urgent = true } : request;
        using var fake = new Reply(AnonymousMessages + (story ? "SendStory" : "SendSingleRecipientMessage"), expected,
            response, decoded => Assert.AreEqual(expected, decoded), expectAuthorization: false);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        Task Send() => ChatConnection.SendSingleGrpcAsync(client, account, MessageTimestamp,
            OriginalSealedDeviceMessages(), authorization, false, true, false, default);
        switch (scenario)
        {
            case "success": await Send(); break;
            case "not found":
            case "unauthorized":
                Assert.AreEqual(scenario == "not found" ? 404 : 401,
                    (await Assert.ThrowsExactlyAsync<ChatResponseException>(Send)).Response.StatusCode);
                break;
            case "mismatch":
                var mismatch = (await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send)).Accounts.Single();
                AssertOriginalMismatch(mismatch, MessagePni, [2, 3], [4, 5], [6, 7]);
                break;
            default: await Assert.ThrowsExactlyAsync<InvalidDataException>(Send); break;
        }
    }

    /// <summary>Checks multi-recipient story results and the group token route against the fake service.</summary>
    [TestMethod]
    [DataRow("empty")]
    [DataRow("unregistered")]
    [DataRow("missing")]
    [DataRow("invalid recipient")]
    [DataRow("unauthorized")]
    [DataRow("empty mismatch")]
    [DataRow("mismatches")]
    [DataRow("empty devices")]
    [DataRow("missing account")]
    [DataRow("invalid device")]
    [DataRow("internal error")]
    [DataRow("group")]
    public async Task GrpcMultiRecipientChatSend(string scenario)
    {
        var message = new Rpc.MultiRecipientMessage { Timestamp = MessageTimestamp, Payload = ByteString.CopyFrom([1, 2, 3]) };
        var token = GroupSendFullToken.Deserialize(Convert.FromBase64String(ReferenceGroupToken));
        bool group = scenario == "group";
        IMessage request = group ? new Rpc.SendMultiRecipientMessageRequest
        {
            Message = message, Urgent = false, Ephemeral = true, GroupSendToken = ByteString.FromBase64(ReferenceGroupToken),
        } : new Rpc.SendMultiRecipientStoryRequest { Message = message, Urgent = true };
        var response = new Rpc.SendMultiRecipientMessageResponse();
        switch (scenario)
        {
            case "empty":
            case "group": response.Success = new(); break;
            case "unregistered":
                response.Success = new();
                response.Success.UnresolvedRecipients.AddRange([ChatConnection.ToGrpcServiceId(MessageAci),
                    ChatConnection.ToGrpcServiceId(MessagePni)]);
                break;
            case "invalid recipient":
                response.Success = new();
                response.Success.UnresolvedRecipients.Add(new LibSignal.Net.Grpc.Common.ServiceIdentifier());
                break;
            case "unauthorized": response.FailedUnidentifiedAuthorization = new() { Description = "too bad" }; break;
            case "empty mismatch": response.MismatchedDevices = new(); break;
            case "mismatches":
            case "empty devices":
            case "missing account":
            case "invalid device":
                response.MismatchedDevices = new();
                var first = new Rpc.MismatchedDevices
                {
                    ServiceIdentifier = ChatConnection.ToGrpcServiceId(MessageAci),
                    MissingDevices = { 50u, 60u }, StaleDevices = { 70u, 80u },
                };
                var second = new Rpc.MismatchedDevices
                {
                    ServiceIdentifier = scenario == "missing account" ? null : ChatConnection.ToGrpcServiceId(MessagePni),
                };
                if (scenario == "invalid device")
                    second.ExtraDevices.Add(5000u);
                else if (scenario != "empty devices")
                    second.ExtraDevices.AddRange([4u, 5u]);
                response.MismatchedDevices.MismatchedDevices.AddRange([first, second]);
                break;
        }
        using var fake = new Reply(AnonymousMessages + (group ? "SendMultiRecipientMessage" : "SendMultiRecipientStory"),
            request, response, expectAuthorization: false, grpcStatus: scenario == "internal error" ? 13 : 0);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        Task<IReadOnlyList<ServiceId>> Send() => ChatConnection.SendMultiGrpcAsync(client, message.Payload.Memory, MessageTimestamp,
            group ? SealedSendAuthorization.WithGroupToken(token) : SealedSendAuthorization.Story, group, !group, default);
        switch (scenario)
        {
            case "group":
            case "empty": Assert.HasCount(0, await Send()); break;
            case "unregistered": CollectionAssert.AreEqual(new[] { MessageAci, MessagePni }, (await Send()).ToArray()); break;
            case "unauthorized":
                Assert.AreEqual(401, (await Assert.ThrowsExactlyAsync<ChatResponseException>(Send)).Response.StatusCode);
                break;
            case "mismatches":
                var mismatches = (await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send)).Accounts;
                Assert.HasCount(2, mismatches);
                AssertOriginalMismatch(mismatches[0], MessageAci, [50, 60], [], [70, 80]);
                AssertOriginalMismatch(mismatches[1], MessagePni, [], [4, 5], []);
                break;
            case "internal error":
                var error = await Assert.ThrowsExactlyAsync<SignalGrpcException>(Send);
                Assert.AreEqual(13, error.StatusCode);
                Assert.AreEqual(ChatFailureKind.Transport, error.Kind);
                break;
            default: await Assert.ThrowsExactlyAsync<InvalidDataException>(Send); break;
        }
    }

    /// <summary>Rejects both online-only story requests before dispatching them to the chat service.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalOnlineOnlyStories(bool multi)
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var fake = new Reply(AnonymousMessages + (multi ? "SendMultiRecipientStory" : "SendStory"),
            new Rpc.SendMultiRecipientStoryRequest(), new Rpc.SendMultiRecipientMessageResponse(), expectAuthorization: false);
        await using var server = await LoopbackGrpcService.StartAsync(HoldChatAsync, fake);
        await using var chat = await server.ConnectChatAsync(new ChatConnectionOptions(), stop.Token);
        var error = await Assert.ThrowsExactlyAsync<ArgumentException>(() => multi
            ? chat.SendMultiRecipientMessageAsync(new byte[] { 1, 2, 3 }, MessageTimestamp, SealedSendAuthorization.Story,
                onlineOnly: true, cancellationToken: stop.Token)
            : chat.SendSealedMessageAsync(MessagePni, MessageTimestamp, OriginalSealedDeviceMessages(), SealedSendAuthorization.Story,
                onlineOnly: true, cancellationToken: stop.Token));
        Assert.AreEqual("onlineOnly", error.ParamName);
        StringAssert.Contains(error.Message, "online-only");
        Assert.AreEqual(0, fake.Calls);
    }

    /// <summary>Checks the original authenticated upload request, relative signed location and upload size error.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalGrpcAttachmentUploadForm(bool tooLarge)
    {
        var response = new Attachment.GetUploadFormResponse();
        if (tooLarge)
            response.ExceedsMaxUploadLength = new();
        else
        {
            response.UploadForm = new() { Cdn = 2, Key = "my key", SignedUploadLocation = "location" };
            response.UploadForm.Headers.Add("one", "val1");
            response.UploadForm.Headers.Add("two", "val2");
        }
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var fake = new Reply("/org.signal.chat.attachments.Attachments/GetUploadForm",
            new Attachment.GetUploadFormRequest { UploadLength = 12345 }, response, expectAuthorization: true);
        await using var server = await LoopbackGrpcService.StartAsync(HoldChatAsync, fake);
        await using var chat = await server.ConnectChatAsync(new ChatConnectionOptions
        {
            Credentials = new SignalCredentials("test", "test"),
        }, stop.Token);
        Task<ChatUploadForm> Fetch() => chat.GetAttachmentUploadFormAsync(12345, stop.Token);
        if (tooLarge)
        {
            var error = await Assert.ThrowsExactlyAsync<ChatResponseException>(Fetch);
            Assert.AreEqual(413, error.Response.StatusCode);
            Assert.AreEqual(ChatFailureKind.ServiceSpecific, error.Kind);
        }
        else
        {
            ChatUploadForm form = await Fetch();
            Assert.AreEqual(2u, form.Cdn);
            Assert.AreEqual("my key", form.Key);
            Assert.AreEqual(new Uri("location", UriKind.Relative), form.UploadLocation);
            Assert.HasCount(2, form.Headers);
            Assert.AreEqual("val1", form.Headers["one"]);
            Assert.AreEqual("val2", form.Headers["two"]);
        }
        Assert.AreEqual(1, fake.Calls);
    }

    private static ChatDeviceMessage[] OriginalSealedDeviceMessages() =>
        [new(ChatEnvelopeType.UnidentifiedSender, new DeviceId(2), 22, new byte[] { 1, 2, 3 }),
            new(ChatEnvelopeType.UnidentifiedSender, new DeviceId(3), 33, new byte[] { 4, 5, 6 })];

    private static void AssertOriginalMismatch(ChatDeviceMismatch mismatch, ServiceId account, uint[] missing, uint[] extra, uint[] stale)
    {
        Assert.AreEqual(account, mismatch.Account);
        CollectionAssert.AreEqual(missing, mismatch.Missing.Select(id => (uint)id.Value).ToArray());
        CollectionAssert.AreEqual(extra, mismatch.Extra.Select(id => (uint)id.Value).ToArray());
        CollectionAssert.AreEqual(stale, mismatch.Stale.Select(id => (uint)id.Value).ToArray());
    }

    private static Rpc.IndividualRecipientMessageBundle MessageBundle(Rpc.SendMessageType type, byte[] first, byte[] second) => new()
    {
        Timestamp = MessageTimestamp,
        Messages = { [2] = new Rpc.IndividualRecipientMessageBundle.Types.Message
        {
            Type = type, RegistrationId = 22, Payload = ByteString.CopyFrom(first),
        }, [3] = new Rpc.IndividualRecipientMessageBundle.Types.Message
        {
            Type = type, RegistrationId = 33, Payload = ByteString.CopyFrom(second),
        } },
    };

    private static Rpc.MismatchedDevices MessageMismatch() => new()
    {
        ServiceIdentifier = ChatConnection.ToGrpcServiceId(MessagePni),
        MissingDevices = { 2u, 3u }, ExtraDevices = { 4u, 5u }, StaleDevices = { 6u, 7u },
    };
}
