// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/{profiles,backups,keys}.rs and rust/net/grpc/proto/org/signal/chat/messages.proto (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.ZkGroup;
using Backup = LibSignal.Net.Grpc.Backups;
using Keys = LibSignal.Net.Grpc.Keys;
using Messages = LibSignal.Net.Grpc.Messages;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Net;

public sealed partial class SignalGrpcClient
{
    /// <summary>Checks identity key fingerprints over the anonymous keys stream.</summary>
    public IAsyncEnumerable<Keys.CheckIdentityKeyResponse> CheckIdentityKeysAsync(
        IAsyncEnumerable<Keys.CheckIdentityKeyRequest> requests, CancellationToken cancellationToken = default) =>
        CallBidirectionalStreamingAsync(Keys.KeysReflection.Descriptor.Services[1].FindMethodByName("CheckIdentityKeys"),
            requests, Keys.CheckIdentityKeyRequest.Parser, Keys.CheckIdentityKeyResponse.Parser,
            cancellationToken: cancellationToken);

    /// <summary>Receives messages over gRPC and sends acknowledgements through the same stream.</summary>
    public IAsyncEnumerable<Messages.GetMessagesResponse> GetMessagesAsync(
        IAsyncEnumerable<Messages.GetMessagesRequest> requests, CancellationToken cancellationToken = default) =>
        CallBidirectionalStreamingAsync(Messages.MessagesReflection.Descriptor.Services[0].FindMethodByName("GetMessages"),
            requests, Messages.GetMessagesRequest.Parser, Messages.GetMessagesResponse.Parser,
            cancellationToken: cancellationToken);

    /// <summary>Fetches a profile key credential and validates it using the server parameters and request context.</summary>
    public async Task<ExpiringProfileKeyCredential> GetProfileKeyCredentialAsync(ProfileKeyCredentialRequestContext context,
        ServerPublicParams server, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(server);
        var request = new Profile.GetProfileKeyCredentialRequest
        {
            AccountIdentifier = ChatConnection.ToGrpcServiceId(context.Aci.ToServiceId()),
            CredentialRequest = ByteString.CopyFrom(context.Request.Serialize()),
            CredentialType = Profile.CredentialType.ExpiringProfileKey,
            UnidentifiedAccessKey = ByteString.CopyFrom(context.ProfileKey.DeriveAccessKey()),
        };
        var response = await CallCoreAsync("/org.signal.chat.profile.ProfileAnonymous/GetProfileKeyCredential", request,
            Profile.GetProfileKeyCredentialResponse.Parser, false, cancellationToken).ConfigureAwait(false);
        if (response.Result is { } result)
            return context.Receive(server, ExpiringProfileKeyCredentialResponse.Deserialize(result.ProfileKeyCredential.Span),
                checked((ulong)now.ToUnixTimeSeconds()));
        if (response.NotFound is not null)
            throw new ChatResponseException(new ChatResponse(404, null, [], null), ChatFailureKind.ServiceSpecific);
        if (response.FailedUnidentifiedAuthorization is not null)
            throw new ChatResponseException(new ChatResponse(403, null, [], null), ChatFailureKind.ServiceSpecific);
        throw new InvalidDataException("Missing profile key credential response.");
    }

    /// <summary>Exchanges a signed backup credential presentation for SVRB connection credentials.</summary>
    public async Task<EnclaveAuth> GetSvrbCredentialsAsync(Backup.SignedPresentation authentication,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authentication);
        var response = await CallCoreAsync("/org.signal.chat.backup.BackupsAnonymous/GetSvrBCredentials",
            new Backup.GetSvrBCredentialsRequest { SignedPresentation = authentication }, Backup.GetSvrBCredentialsResponse.Parser,
            false, cancellationToken).ConfigureAwait(false);
        if (response.SvrbCredentials is { } credentials)
            return new EnclaveAuth(credentials.Username, credentials.Password);
        if (response.FailedAuthentication is not null)
            throw new ChatResponseException(new ChatResponse(403, null, [], null), ChatFailureKind.ServiceSpecific);
        throw new InvalidDataException("Missing SVRB credentials response.");
    }
}
