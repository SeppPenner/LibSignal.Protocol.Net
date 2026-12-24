// SPDX-License-Identifier: AGPL-3.0-only
// Exercises ports of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/account/AccountApi.kt
// and lib/network/src/main/java/org/signal/network/api/LinkDeviceApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.Service;
using LibSignal.Provisioning;
using LibSignal.Service.Account;
using LibSignal.Service.Link;
using LibSignal.Service.Proto.Provisioning;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Account = LibSignal.Net.Grpc.Account;
using Device = LibSignal.Net.Grpc.Device;
using Rpc = LibSignal.Net.Grpc.Provisioning;
using Socket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private const string AccountPath = "/org.signal.chat.account.Accounts/";
    private const string DevicePath = "/org.signal.chat.device.Devices/";
    private const string ProvisioningPath = "/org.signal.chat.provisioning.Provisioning/";

    /// <summary>Enumerates the gRPC-backed Signal-Android account and device entry points.</summary>
    public static IEnumerable<object[]> AndroidAccountAndDeviceMethods => new[] { typeof(AccountApi), typeof(LinkDeviceApi) }
        .SelectMany(type => type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
        .Where(method => ChatServiceEndpointTests.GrpcMethods.Contains(method.Name))
        .Select(method => new object[] { method.Name });

    /// <summary>Checks the wrapper's authenticated request and wire response through the in-process gRPC service.</summary>
    [TestMethod]
    [DynamicData(nameof(AndroidAccountAndDeviceMethods))]
    public async Task AndroidAccountAndDeviceEndpoint(string endpoint)
    {
        await using var unused = new Socket(_ => throw new AssertFailedException("Expected a gRPC call."), true);
        if (endpoint == nameof(LinkDeviceApi.ProvisionPostQuantumAsync))
        {
            await AndroidProvisioningSenderAsync(unused);
            return;
        }

        var svr = new SvrKey(new byte[32]);
        ByteString hash = ByteString.CopyFrom(new byte[32]);
        var handle = Guid.Parse("12345678-1234-1234-1234-123456789012");
        ByteString ciphertext = ByteString.CopyFromUtf8("encrypted");
        var deviceId = new DeviceId(2);
        AndroidGrpcCase test = endpoint switch
        {
            nameof(AccountApi.SetFcmTokenAsync) => new(DevicePath + "SetPushToken",
                new Device.SetPushTokenRequest { FcmTokenRequest = new() { FcmToken = "fcm-token" } },
                new Device.SetPushTokenResponse(), client => CreateAccount(client).SetFcmTokenAsync("fcm-token")),
            nameof(AccountApi.ClearFcmTokenAsync) => new(DevicePath + "ClearPushToken", new Device.ClearPushTokenRequest(),
                new Device.ClearPushTokenResponse(), client => CreateAccount(client).ClearFcmTokenAsync()),
            nameof(AccountApi.SetPhoneNumberDiscoverabilityAsync) => new(AccountPath + "SetDiscoverableByPhoneNumber",
                new Account.SetDiscoverableByPhoneNumberRequest { DiscoverableByPhoneNumber = true },
                new Account.SetDiscoverableByPhoneNumberResponse(), client => CreateAccount(client).SetPhoneNumberDiscoverabilityAsync(true)),
            nameof(AccountApi.EnableRegistrationLockAsync) => new(AccountPath + "SetRegistrationLock",
                new Account.SetRegistrationLockRequest { RegistrationLock = ByteString.CopyFrom(svr.DeriveRegistrationLock()) },
                new Account.SetRegistrationLockResponse(), client => CreateAccount(client).EnableRegistrationLockAsync(svr)),
            nameof(AccountApi.DisableRegistrationLockAsync) => new(AccountPath + "ClearRegistrationLock",
                new Account.ClearRegistrationLockRequest(), new Account.ClearRegistrationLockResponse(),
                client => CreateAccount(client).DisableRegistrationLockAsync()),
            nameof(AccountApi.SetRegistrationRecoveryPasswordAsync) => new(AccountPath + "SetRegistrationRecoveryPassword",
                new Account.SetRegistrationRecoveryPasswordRequest
                {
                    RegistrationRecoveryPassword = ByteString.CopyFrom(svr.DeriveRegistrationRecoveryPassword())
                }, new Account.SetRegistrationRecoveryPasswordResponse(), client => CreateAccount(client).SetRegistrationRecoveryPasswordAsync(svr)),
            nameof(AccountApi.ReserveUsernameAsync) => new(AccountPath + "ReserveUsernameHash",
                new Account.ReserveUsernameHashRequest { UsernameHashes = { hash } },
                new Account.ReserveUsernameHashResponse { UsernameHash = hash },
                async client => Assert.AreEqual(hash, await CreateAccount(client).ReserveUsernameAsync([hash.Memory])),
                new Account.ReserveUsernameHashResponse { UsernameNotAvailable = new() }, typeof(SignalServiceException<UsernameMutationError>)),
            nameof(AccountApi.DeleteUsernameAsync) => new(AccountPath + "DeleteUsernameHash",
                new Account.DeleteUsernameHashRequest(), new Account.DeleteUsernameHashResponse(),
                client => CreateAccount(client).DeleteUsernameAsync()),
            nameof(AccountApi.SetUsernameLinkAsync) => new(AccountPath + "SetUsernameLink",
                new Account.SetUsernameLinkRequest { UsernameCiphertext = ciphertext, KeepLinkHandle = true },
                new Account.SetUsernameLinkResponse { UsernameLinkHandle = ByteString.CopyFrom(handle.ToByteArray(bigEndian: true)) },
                async client => Assert.AreEqual(handle, await CreateAccount(client).SetUsernameLinkAsync(ciphertext.Memory, true)),
                new Account.SetUsernameLinkResponse { NoUsernameSet = new() }, typeof(SignalServiceException<UsernameMutationError>)),
            nameof(AccountApi.DeleteUsernameLinkAsync) => new(AccountPath + "DeleteUsernameLink",
                new Account.DeleteUsernameLinkRequest(), new Account.DeleteUsernameLinkResponse(),
                client => CreateAccount(client).DeleteUsernameLinkAsync()),
            nameof(LinkDeviceApi.GetDevicesAsync) => new(DevicePath + "GetDevices", new Device.GetDevicesRequest(),
                new Device.GetDevicesResponse
                {
                    Devices = { new Device.GetDevicesResponse.Types.LinkedDevice { Id = 2, RegistrationId = 42, Name = ciphertext } }
                }, async client => Assert.AreEqual(deviceId, (await new LinkDeviceApi(unused, client).GetDevicesAsync()).Single().Id)),
            nameof(LinkDeviceApi.RemoveDeviceAsync) => new(DevicePath + "RemoveDevice", new Device.RemoveDeviceRequest { Id = 2 },
                new Device.RemoveDeviceResponse(), client => new LinkDeviceApi(unused, client).RemoveDeviceAsync(deviceId)),
            nameof(LinkDeviceApi.SetDeviceNameAsync) => new(DevicePath + "SetDeviceName",
                new Device.SetDeviceNameRequest { Id = 2, Name = ciphertext }, new Device.SetDeviceNameResponse { Success = new() },
                client => new LinkDeviceApi(unused, client).SetDeviceNameAsync(deviceId, ciphertext.Memory),
                new Device.SetDeviceNameResponse { TargetDeviceNotFound = new() }, typeof(DeviceNotFoundException)),
            _ => throw new AssertFailedException($"Missing Android gRPC fixture for {endpoint}.")
        };

        using (var fake = new Reply(test.Path, test.Request, test.Success, expectAuthorization: true))
        using (var client = fake.CreateClient(authenticated: true))
        {
            await test.Invoke(client);
            Assert.AreEqual(1, fake.Calls);
        }

        using (var fake = new Reply(test.Path, test.Request, test.Failure ?? test.Success, expectAuthorization: true,
            grpcStatus: test.Failure is null ? 16 : 0))
        using (var client = fake.CreateClient(authenticated: true))
        {
            var error = await Assert.ThrowsAsync<Exception>(() => test.Invoke(client));
            Assert.AreEqual(test.ExceptionType ?? typeof(SignalGrpcException), error.GetType());
            if (error is SignalGrpcException transport)
                Assert.AreEqual(16, transport.StatusCode);
            if (error is SignalServiceException<UsernameMutationError> username)
                Assert.AreEqual(endpoint == nameof(AccountApi.ReserveUsernameAsync) ?
                    UsernameMutationError.UsernameNotAvailable : UsernameMutationError.UsernameNotSet, username.Error);
            Assert.AreEqual(1, fake.Calls);
        }

        AccountApi CreateAccount(SignalGrpcClient client) => new(unused, client);
    }

    private static async Task AndroidProvisioningSenderAsync(Socket socket)
    {
        var address = ByteString.CopyFromUtf8("abcdefghijklmnop");
        var message = new ProvisionMessage { ProvisioningCode = "link-code" };
        foreach (int failure in new[] { 0, 1, 2 })
        {
            using var receiver = ProvisioningCipherV2.Generate(ProvisioningType.Link);
            var key = ByteString.CopyFrom(receiver.GetPublicKey());
            var qr = new ProvisioningQrCode(address, receiver.GetPublicKeyHash(), receiver.GetPresharedKey());
            using var fetch = new Reply(ProvisioningPath + "GetProvisioningPublicKey",
                new Rpc.GetProvisioningPublicKeyRequest { Address = address },
                failure == 1 ? new Rpc.GetProvisioningPublicKeyResponse { NotFound = new() }
                    : new Rpc.GetProvisioningPublicKeyResponse { PublicKey = key }, expectAuthorization: true);
            using var send = new Reply(ProvisioningPath + "SendProvisioningMessage", new Rpc.SendProvisioningMessageRequest(),
                failure == 2 ? new Rpc.SendProvisioningMessageResponse { NotFound = new() }
                    : new Rpc.SendProvisioningMessageResponse { Success = new() }, request =>
                {
                    var envelope = (Rpc.SendProvisioningMessageRequest)request;
                    Assert.AreEqual(address, envelope.Address);
                    Assert.AreEqual(message, ProvisionMessage.Parser.ParseFrom(receiver.Decrypt(envelope.Message.Span).Message));
                }, expectAuthorization: true);
            using var route = new RoutedReply(fetch, send);
            using var client = new SignalGrpcClient(new Uri("https://localhost"), new HttpMessageInvoker(route, false),
                new Dictionary<string, string> { ["authorization"] = "Basic dGVzdDp0ZXN0" }, new SignalNetworkOptions(), ownsTransport: true);
            var api = new LinkDeviceApi(socket, client);
            if (failure == 0)
                Assert.IsTrue((await api.ProvisionPostQuantumAsync(qr, message)).Envelope.Length > 0);
            else
                Assert.AreEqual(ProvisioningPeerError.AddressNotFound,
                    (await Assert.ThrowsExactlyAsync<SignalServiceException<ProvisioningPeerError>>(() =>
                        api.ProvisionPostQuantumAsync(qr, message))).Error);
            Assert.AreEqual(1, fetch.Calls);
            Assert.AreEqual(failure == 1 ? 0 : 1, send.Calls);
        }
    }

    private sealed record AndroidGrpcCase(string Path, IMessage Request, IMessage Success, Func<SignalGrpcClient, Task> Invoke,
        IMessage? Failure = null, Type? ExceptionType = null);

    private sealed class RoutedReply(Reply fetch, Reply send) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using var handler = new HttpMessageInvoker(request.RequestUri!.AbsolutePath.EndsWith("/SendProvisioningMessage",
                StringComparison.Ordinal) ? send : fetch, false);
            return await handler.SendAsync(request, cancellationToken);
        }
    }
}
