// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api.rs and rust/net/chat/src/grpc/messages.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Rpc = LibSignal.Net.Grpc.Messages;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string AuthMessages = "/org.signal.chat.messages.Messages/";
    private const string AnonymousMessages = "/org.signal.chat.messages.MessagesAnonymous/";
    private const ulong MessageTimestamp = 1700000000000;
    private static readonly ServiceId MessageAci = new Aci(new Guid("00000000-0000-0000-0000-000000000033")).ToServiceId();
    private static readonly ServiceId MessagePni = new Pni(new Guid("00000000-0000-0000-0000-000000000044")).ToServiceId();

    /// <summary>Checks the full serialized group send token used in upstream chat fixtures.</summary>
    [TestMethod]
    public void SerializedGroupSendToken()
    {
        var wire = new byte[33];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(wire.AsSpan(1), 16);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(wire.AsSpan(25), MessageTimestamp);
        var token = GroupSendFullToken.Deserialize(wire);
        Assert.AreEqual(MessageTimestamp, token.Expiration);
        CollectionAssert.AreEqual(Convert.FromBase64String("ABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABo5c+LAQAA"), token.Serialize());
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
        var bundle = MessageBundle(Rpc.SendMessageType.DoubleRatchet);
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
        using var fake = new Reply(AuthMessages + (sync ? "SendSyncMessage" : "SendMessage"), request, response, expectAuthorization: true);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        Task Send() => ChatConnection.SendSingleGrpcAsync(client, MessagePni, MessageTimestamp,
            [new(ChatEnvelopeType.DoubleRatchet, new DeviceId(2), 23, new byte[] { 254, 254 })], null, false, true, sync, default);
        switch (scenario)
        {
            case "success": await Send(); break;
            case "not found" when !sync:
                Assert.AreEqual(404, (await Assert.ThrowsExactlyAsync<ChatResponseException>(Send)).Response.StatusCode);
                break;
            case "mismatch":
                var mismatch = (await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send)).Accounts.Single();
                Assert.AreEqual(MessagePni, mismatch.Account);
                CollectionAssert.AreEqual(new[] { new DeviceId(2), new DeviceId(3) }, mismatch.Missing.ToArray());
                CollectionAssert.AreEqual(new[] { new DeviceId(4), new DeviceId(5) }, mismatch.Extra.ToArray());
                CollectionAssert.AreEqual(new[] { new DeviceId(6), new DeviceId(7) }, mismatch.Stale.ToArray());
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
        var bundle = MessageBundle(Rpc.SendMessageType.UnidentifiedSender);
        var destination = ChatConnection.ToGrpcServiceId(MessagePni);
        var request = new Rpc.SendSealedSenderMessageRequest { Destination = destination, Messages = bundle, Urgent = true };
        SealedSendAuthorization authorization;
        switch (authentication)
        {
            case "group":
                var token = new GroupSendFullToken([1, 2, 3], 1700006400);
                request.GroupSendToken = ByteString.CopyFrom(token.Serialize());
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
                byte[] key = Enumerable.Repeat((byte)2, 16).ToArray();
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
            case "unauthorized": response.FailedUnidentifiedAuthorization = new(); break;
        }
        bool story = authentication == "story";
        using var fake = new Reply(AnonymousMessages + (story ? "SendStory" : "SendSingleRecipientMessage"), story
            ? new Rpc.SendStoryMessageRequest { Destination = destination, Messages = bundle, Urgent = true } : request,
            response, expectAuthorization: false);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        Task Send() => ChatConnection.SendSingleGrpcAsync(client, MessagePni, MessageTimestamp,
            [new(ChatEnvelopeType.UnidentifiedSender, new DeviceId(2), 23, new byte[] { 254, 254 })], authorization, false, true, false, default);
        switch (scenario)
        {
            case "success": await Send(); break;
            case "not found":
            case "unauthorized":
                Assert.AreEqual(scenario == "not found" ? 404 : 401,
                    (await Assert.ThrowsExactlyAsync<ChatResponseException>(Send)).Response.StatusCode);
                break;
            case "mismatch":
                Assert.AreEqual(MessagePni, (await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send)).Accounts.Single().Account);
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
        var message = new Rpc.MultiRecipientMessage { Timestamp = MessageTimestamp, Payload = ByteString.CopyFrom([7, 8, 9]) };
        var token = new GroupSendFullToken([1, 2, 3], 1700006400);
        bool group = scenario == "group";
        IMessage request = group ? new Rpc.SendMultiRecipientMessageRequest
        {
            Message = message, Urgent = true, Ephemeral = true, GroupSendToken = ByteString.CopyFrom(token.Serialize()),
        } : new Rpc.SendMultiRecipientStoryRequest { Message = message, Urgent = true };
        var response = new Rpc.SendMultiRecipientMessageResponse();
        switch (scenario)
        {
            case "empty":
            case "group": response.Success = new(); break;
            case "unregistered":
                response.Success = new();
                response.Success.UnresolvedRecipients.Add(ChatConnection.ToGrpcServiceId(MessageAci));
                break;
            case "invalid recipient":
                response.Success = new();
                response.Success.UnresolvedRecipients.Add(new LibSignal.Net.Grpc.Common.ServiceIdentifier());
                break;
            case "unauthorized": response.FailedUnidentifiedAuthorization = new(); break;
            case "empty mismatch": response.MismatchedDevices = new(); break;
            case "mismatches":
            case "empty devices":
            case "missing account":
            case "invalid device":
                response.MismatchedDevices = new();
                var second = new Rpc.MismatchedDevices
                {
                    ServiceIdentifier = scenario == "missing account" ? null : ChatConnection.ToGrpcServiceId(MessageAci),
                };
                if (scenario != "empty devices")
                    second.ExtraDevices.Add(scenario == "invalid device" ? 5000u : 4u);
                response.MismatchedDevices.MismatchedDevices.AddRange([MessageMismatch(), second]);
                break;
        }
        using var fake = new Reply(AnonymousMessages + (group ? "SendMultiRecipientMessage" : "SendMultiRecipientStory"),
            request, response, expectAuthorization: false, grpcStatus: scenario == "internal error" ? 13 : 0);
        await using var fakeServer = await LoopbackGrpcService.StartAsync(fake);
        using var client = fakeServer.CreateClient(authenticated: true);
        Task<IReadOnlyList<ServiceId>> Send() => ChatConnection.SendMultiGrpcAsync(client, message.Payload.Memory, MessageTimestamp,
            group ? SealedSendAuthorization.WithGroupToken(token) : SealedSendAuthorization.Story, group, true, default);
        switch (scenario)
        {
            case "group":
            case "empty": Assert.HasCount(0, await Send()); break;
            case "unregistered": Assert.AreEqual(MessageAci, (await Send()).Single()); break;
            case "unauthorized":
                Assert.AreEqual(401, (await Assert.ThrowsExactlyAsync<ChatResponseException>(Send)).Response.StatusCode);
                break;
            case "mismatches":
                var mismatches = (await Assert.ThrowsExactlyAsync<ChatDeviceMismatchException>(Send)).Accounts;
                CollectionAssert.AreEqual(new[] { MessagePni, MessageAci }, mismatches.Select(item => item.Account).ToArray());
                break;
            case "internal error":
                Assert.AreEqual(ChatFailureKind.Transport, (await Assert.ThrowsExactlyAsync<SignalGrpcException>(Send)).Kind);
                break;
            default: await Assert.ThrowsExactlyAsync<InvalidDataException>(Send); break;
        }
    }

    private static Rpc.IndividualRecipientMessageBundle MessageBundle(Rpc.SendMessageType type) => new()
    {
        Timestamp = MessageTimestamp,
        Messages = { [2] = new Rpc.IndividualRecipientMessageBundle.Types.Message
        {
            Type = type, RegistrationId = 23, Payload = ByteString.CopyFrom([254, 254]),
        } },
    };

    private static Rpc.MismatchedDevices MessageMismatch() => new()
    {
        ServiceIdentifier = ChatConnection.ToGrpcServiceId(MessagePni),
        MissingDevices = { 2u, 3u }, ExtraDevices = { 4u, 5u }, StaleDevices = { 6u, 7u },
    };
}
