// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/svr/SecureValueRecoveryV2.kt,
// SecureValueRecoveryV3.kt, Svr3Credentials.kt and Svr2Socket.kt and
// core/util-jvm/src/main/java/org/signal/core/util/PinHashUtil.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.AccountKeys;
using LibSignal.Attest;
using LibSignal.Net;
using LibSignal.Service.Keys;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Svr;

/// <summary>Backs up and restores the account master key using the PIN-protected SVR2 enclave.</summary>
public sealed class SecureValueRecoveryV2
{
    private readonly SignalWebSocket authenticated;
    private readonly ulong groupId;
    private readonly Func<EnclaveAuth, CancellationToken, Task<ISvr2Protocol>> connect;

    /// <summary>Uses the selected environment's current SVR2 enclave.</summary>
    public SecureValueRecoveryV2(SignalWebSocket authenticated, SignalNetwork network)
        : this(authenticated, EnclaveConstants.Svr2Config(Convert.FromHexString(network.Environment.Svr2Measurement))!.GroupId,
            async (auth, token) => await network.ConnectSvr2Async(auth, cancellationToken: token).ConfigureAwait(false))
    {
    }

    internal SecureValueRecoveryV2(SignalWebSocket authenticated, ulong groupId,
        Func<EnclaveAuth, CancellationToken, Task<ISvr2Protocol>> connect) =>
        (this.authenticated, this.groupId, this.connect) = (authenticated, groupId, connect);

    /// <summary>Fetches the short-lived credentials for the current SVR2 enclave.</summary>
    public Task<EnclaveAuth> GetAuthorizationAsync(CancellationToken cancellationToken = default) =>
        authenticated.RequestJsonAsync<EnclaveAuth>(HttpMethod.Get, "/v2/svr/auth", cancellationToken: cancellationToken);

    /// <summary>Uploads the encrypted master key and returns exposure state that can be saved and resumed.</summary>
    public async Task<Svr2BackupSession> SetPinAsync(string pin, SvrKey masterKey, uint maxTries = 10,
        CancellationToken cancellationToken = default)
    {
        EnclaveAuth auth = await GetAuthorizationAsync(cancellationToken).ConfigureAwait(false);
        PinHash hash = MakePinHash(pin, auth);
        ISvr2Protocol client = await connect(auth, cancellationToken).ConfigureAwait(false);
        await using var disposable = client as IAsyncDisposable;
        return await Svr2BackupSession.StartAsync(client, hash.GetAccessKey(), hash.EncodeMasterKey(masterKey),
            maxTries, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Finishes exposing a saved backup without resetting its remaining attempts.</summary>
    public Task ResumeAsync(Svr2BackupSession backup, CancellationToken cancellationToken = default) =>
        backup.FinishAsync(async token => await connect(await GetAuthorizationAsync(token).ConfigureAwait(false), token)
            .ConfigureAwait(false), cancellationToken);

    /// <summary>Restores the master key using pre-registration credentials or the current device's credentials.</summary>
    public async Task<(SvrKey Key, uint TriesRemaining)> RestoreAsync(string pin, EnclaveAuth? authorization = null,
        CancellationToken cancellationToken = default)
    {
        EnclaveAuth auth = authorization ?? await GetAuthorizationAsync(cancellationToken).ConfigureAwait(false);
        ISvr2Protocol client = await connect(auth, cancellationToken).ConfigureAwait(false);
        await using var disposable = client as IAsyncDisposable;
        return await Svr2Operations.RestoreMasterKeyAsync(client, MakePinHash(pin, auth), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes the stored SVR2 backup.</summary>
    public async Task DeleteAsync(CancellationToken cancellationToken = default)
    {
        ISvr2Protocol client = await connect(await GetAuthorizationAsync(cancellationToken).ConfigureAwait(false),
            cancellationToken).ConfigureAwait(false);
        await using var disposable = client as IAsyncDisposable;
        await Svr2Operations.DeleteAsync(client, cancellationToken).ConfigureAwait(false);
    }

    private PinHash MakePinHash(string input, EnclaveAuth auth)
    {
        string pin = input.Trim();
        if (pin.All(char.IsDigit))
            pin = string.Concat(pin.Select(digit => (char)('0' + CharUnicodeInfo.GetDecimalDigitValue(digit))));
        return PinHash.Create(Encoding.UTF8.GetBytes(pin.Normalize(NormalizationForm.FormKD)),
            PinHash.MakeSalt(auth.Username, groupId));
    }
}

/// <summary>The legacy SVR3 login and optional persisted share set.</summary>
/// <param name="Authorization">The credentials for the enclave.</param>
/// <param name="ShareSet">The optional encrypted share set from the service.</param>
public sealed record Svr3Authorization(EnclaveAuth Authorization, ReadOnlyMemory<byte>? ShareSet);

/// <summary>Fetches legacy SVR3 credentials. Signal-Android v8.40.2 disables legacy SVR3 backup and restore.</summary>
public sealed class SecureValueRecoveryV3(SignalWebSocket authenticated)
{
    /// <summary>Fetches the account's legacy SVR3 credentials and share set.</summary>
    public async Task<Svr3Authorization> GetAuthorizationAsync(CancellationToken cancellationToken = default)
    {
        var response = await authenticated.RequestJsonAsync<Credentials>(HttpMethod.Get, "/v3/backup/auth",
            cancellationToken: cancellationToken).ConfigureAwait(false);
        try
        {
            if (response.Username is null || response.Password is null)
                throw new MalformedServiceResponseException("The SVR3 response lacks credentials.");
            return new(new EnclaveAuth(response.Username, response.Password),
                response.ShareSet is null ? null : KeysApi.Decode(response.ShareSet));
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("The SVR3 response has an invalid share set.", error);
        }
    }

    private sealed record Credentials(string? Username, string? Password, string? ShareSet);
}
