// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/usernames.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Usernames;
using Account = LibSignal.Net.Grpc.Account;
using Confirmation = LibSignal.Net.Grpc.Account.ConfirmUsernameHashResponse.ResponseOneofCase;

namespace LibSignal.Net;

/// <summary>Identifies a service rejection for a username change.</summary>
public enum UsernameMutationError
{
    /// <summary>The service could not reserve or confirm the requested username.</summary>
    UsernameNotAvailable,
    /// <summary>The requested username reservation does not exist.</summary>
    ReservationNotFound,
    /// <summary>The account must set a username before updating its link.</summary>
    UsernameNotSet,
}

public sealed partial class SignalGrpcClient
{
    /// <summary>Reserves the first available username hash from a prioritized list.</summary>
    public async Task<ByteString> ReserveUsernameHashAsync(IEnumerable<ReadOnlyMemory<byte>> hashes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(hashes);
        var request = new Account.ReserveUsernameHashRequest();
        foreach (ReadOnlyMemory<byte> hash in hashes)
        {
            if (hash.Length != 32)
                throw new ArgumentException("Expected 32-byte username hashes.", nameof(hashes));
            request.UsernameHashes.Add(ByteString.CopyFrom(hash.Span));
        }
        var response = await ReserveUsernameHashAsync(request, cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            Account.ReserveUsernameHashResponse.ResponseOneofCase.UsernameHash when response.UsernameHash.Length == 32 =>
                response.UsernameHash,
            Account.ReserveUsernameHashResponse.ResponseOneofCase.UsernameHash =>
                throw new InvalidDataException("Expected a 32-byte username hash in the reservation."),
            Account.ReserveUsernameHashResponse.ResponseOneofCase.UsernameNotAvailable =>
                throw new SignalServiceException<UsernameMutationError>(UsernameMutationError.UsernameNotAvailable),
            _ => throw new InvalidDataException("Missing username reservation response."),
        };
    }

    /// <summary>Confirms a reserved username with a fresh proof and returns the generated link handle.</summary>
    public async Task<Guid> ConfirmUsernameAsync(Username username, ReadOnlyMemory<byte> ciphertext,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(username);
        var response = await ConfirmUsernameHashAsync(new Account.ConfirmUsernameHashRequest
        {
            UsernameHash = ByteString.CopyFrom(username.Hash()),
            ZkProof = ByteString.CopyFrom(username.GenerateProof()),
            UsernameCiphertext = ByteString.CopyFrom(ciphertext.Span),
        }, cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            Confirmation.ConfirmedUsernameHash => ParseUsernameLinkHandle(response.ConfirmedUsernameHash.UsernameLinkHandle),
            Confirmation.ReservationNotFound => throw new SignalServiceException<UsernameMutationError>(UsernameMutationError.ReservationNotFound),
            Confirmation.UsernameNotAvailable => throw new SignalServiceException<UsernameMutationError>(UsernameMutationError.UsernameNotAvailable),
            _ => throw new InvalidDataException("Missing username confirmation response."),
        };
    }

    /// <summary>Sets the encrypted username for the link and returns its current or newly assigned handle.</summary>
    public async Task<Guid> SetUsernameLinkAsync(ReadOnlyMemory<byte> ciphertext, bool keepLinkHandle,
        CancellationToken cancellationToken = default)
    {
        var response = await SetUsernameLinkAsync(new Account.SetUsernameLinkRequest
        {
            UsernameCiphertext = ByteString.CopyFrom(ciphertext.Span),
            KeepLinkHandle = keepLinkHandle,
        }, cancellationToken).ConfigureAwait(false);
        return response.ResponseCase switch
        {
            Account.SetUsernameLinkResponse.ResponseOneofCase.UsernameLinkHandle => ParseUsernameLinkHandle(response.UsernameLinkHandle),
            Account.SetUsernameLinkResponse.ResponseOneofCase.NoUsernameSet =>
                throw new SignalServiceException<UsernameMutationError>(UsernameMutationError.UsernameNotSet),
            _ => throw new InvalidDataException("Missing set-username-link response."),
        };
    }

    /// <summary>Clears the username reservation, ciphertext and link for the authenticated account.</summary>
    public Task DeleteUsernameHashAsync(CancellationToken cancellationToken = default) =>
        DeleteUsernameHashAsync(new Account.DeleteUsernameHashRequest(), cancellationToken);

    /// <summary>Clears the username ciphertext and deactivates the link for the authenticated account.</summary>
    public Task DeleteUsernameLinkAsync(CancellationToken cancellationToken = default) =>
        DeleteUsernameLinkAsync(new Account.DeleteUsernameLinkRequest(), cancellationToken);

    private static Guid ParseUsernameLinkHandle(ByteString bytes) => bytes.Length == 16
        ? new Guid(bytes.Span, bigEndian: true)
        : throw new InvalidDataException("Invalid username link handle UUID.");
}
