// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/{profiles,backups,keys,messages,stickers}.rs and
// rust/net/grpc/proto/org/signal/chat/{calling,messages}.proto (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.ZkGroup;
using Backup = LibSignal.Net.Grpc.Backups;
using Keys = LibSignal.Net.Grpc.Keys;
using Messages = LibSignal.Net.Grpc.Messages;
using Profile = LibSignal.Net.Grpc.Profile;
using Attachments = LibSignal.Net.Grpc.Attachments;
using Calling = LibSignal.Net.Grpc.Calling;
using Common = LibSignal.Net.Grpc.Common;

namespace LibSignal.Net;

/// <summary>Upload forms for a sticker pack and its manifest.</summary>
/// <param name="PackId">The assigned sticker pack identifier.</param>
/// <param name="Manifest">The upload form for the pack manifest.</param>
/// <param name="Stickers">The upload forms for the stickers in the requested order.</param>
public sealed record StickerUploadForms(string PackId, Common.S3UploadForm Manifest, IReadOnlyList<Common.S3UploadForm> Stickers);

public sealed partial class SignalGrpcClient
{
    /// <summary>Fetches TURN and STUN relay addresses and credentials for the account.</summary>
    public async Task<IReadOnlyList<Calling.GetCallingRelaysResponse.Types.Relay>> GetCallingRelaysAsync(
        CancellationToken cancellationToken = default)
    {
        var response = await GetCallingRelaysAsync(new Calling.GetCallingRelaysRequest(), cancellationToken).ConfigureAwait(false);
        return Array.AsReadOnly(response.Relays.ToArray());
    }

    /// <summary>Creates upload forms for the specified number of stickers and their manifest.</summary>
    public async Task<StickerUploadForms> GetStickerUploadFormsAsync(uint stickerCount, CancellationToken cancellationToken = default)
    {
        var response = await GetStickerUploadFormAsync(new Attachments.GetStickerUploadFormRequest { StickerCount = stickerCount },
            cancellationToken).ConfigureAwait(false);
        if (response.StickerUploadForms.Count != stickerCount)
            throw new InvalidDataException("The response contained the wrong number of sticker upload forms.");
        return new StickerUploadForms(response.PackId,
            response.ManifestUploadForm ?? throw new InvalidDataException("Missing sticker manifest upload form."),
            Array.AsReadOnly(response.StickerUploadForms.ToArray()));
    }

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

    /// <summary>Reports a delivered message as spam using its server GUID and optional spam token.</summary>
    public Task ReportMessageAsync(Aci source, Guid messageGuid, ReadOnlyMemory<byte> spamToken = default,
        CancellationToken cancellationToken = default) =>
        ReportMessageAsync(new Messages.ReportMessageRequest
        {
            SourceServiceIdentifier = ChatConnection.ToGrpcServiceId(source.ToServiceId()),
            MessageGuid = ByteString.CopyFrom(messageGuid.ToByteArray(bigEndian: true)),
            ReportSpamToken = ByteString.CopyFrom(spamToken.Span),
        }, cancellationToken);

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
        var response = await GetProfileKeyCredentialAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.Result is { } result)
        {
            ExpiringProfileKeyCredentialResponse credential;
            try
            {
                credential = ExpiringProfileKeyCredentialResponse.Deserialize(result.ProfileKeyCredential.Span);
            }
            catch (Exception error) when (error is CryptographicException or FormatException or ArgumentException or IOException)
            {
                throw new InvalidDataException("Failed to deserialize profile key credential.", error);
            }
            try
            {
                return context.Receive(server, credential, checked((ulong)now.ToUnixTimeSeconds()));
            }
            catch (CryptographicException error)
            {
                throw new InvalidDataException("Verification failure for profile key credential.", error);
            }
        }
        if (response.NotFound is not null)
            throw new ChatResponseException(new ChatResponse(404, null, [], null), ChatFailureKind.ServiceSpecific);
        if (response.FailedUnidentifiedAuthorization is not null)
            throw new ChatResponseException(new ChatResponse(403, null, [], null), ChatFailureKind.ServiceSpecific);
        throw new InvalidDataException("Profile key credential missing response.");
    }

    /// <summary>Exchanges a signed backup credential presentation for SVRB connection credentials.</summary>
    public async Task<EnclaveAuth> GetSvrbCredentialsAsync(Backup.SignedPresentation authentication,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authentication);
        var response = await GetSvrBCredentialsAsync(new Backup.GetSvrBCredentialsRequest { SignedPresentation = authentication },
            cancellationToken).ConfigureAwait(false);
        if (response.SvrbCredentials is { } credentials)
            return new EnclaveAuth(credentials.Username, credentials.Password);
        if (response.FailedAuthentication is not null)
            throw new ChatResponseException(new ChatResponse(403, null, [], null), ChatFailureKind.ServiceSpecific);
        throw new InvalidDataException("Missing SVRB credentials response.");
    }
}
