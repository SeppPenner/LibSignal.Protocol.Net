// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/services/ProfileService.java,
// api/profiles/SignalServiceProfile.kt, ProfileAndCredential.java, SignalServiceProfileWrite.kt and
// internal/push/IdentityCheckRequest.kt, IdentityCheckResponse.kt, ProfileAvatarUploadAttributes.kt,
// and lib/network/src/main/java/org/signal/network/api/ProfileApi.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Protocol;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto.Groups;
using LibSignal.ZkGroup;
using SignalWebSocket = LibSignal.Service.WebSocket.SignalWebSocket;

namespace LibSignal.Service.Profiles;

/// <summary>The encrypted fields and public metadata returned by the profile service.</summary>
public sealed class SignalServiceProfile
{
    /// <summary>The base64-encoded public identity key.</summary>
    public string? IdentityKey { get; init; }
    /// <summary>The encrypted name, encoded as base64.</summary>
    public string? Name { get; init; }
    /// <summary>The encrypted about text, encoded as base64.</summary>
    public string? About { get; init; }
    /// <summary>The encrypted about emoji, encoded as base64.</summary>
    public string? AboutEmoji { get; init; }
    /// <summary>The encrypted payments address, encoded as base64.</summary>
    public string? PaymentAddress { get; init; }
    /// <summary>The path of the encrypted avatar on CDN 0.</summary>
    public string? Avatar { get; init; }
    /// <summary>The sealed sender access verifier, encoded as base64.</summary>
    public string? UnidentifiedAccess { get; init; }
    /// <summary>Whether the account permits unrestricted unidentified access.</summary>
    public bool UnrestrictedUnidentifiedAccess { get; init; }
    /// <summary>Capability flags advertised by the profile owner.</summary>
    public IReadOnlyDictionary<string, bool>? Capabilities { get; init; }
    /// <summary>The account or phone-number service identifier.</summary>
    [JsonPropertyName("uuid")]
    public string? ServiceId { get; init; }
    /// <summary>The base64-encoded response to a credential request.</summary>
    public string? Credential { get; init; }
    /// <summary>The service's badge descriptors.</summary>
    public IReadOnlyList<JsonElement>? Badges { get; init; }
    /// <summary>The encrypted phone-number sharing preference, encoded as base64.</summary>
    public string? PhoneNumberSharing { get; init; }
}

/// <summary>A fetched profile and its verified profile credential, if requested and supplied.</summary>
/// <param name="Profile">The profile metadata and encrypted values.</param>
/// <param name="Credential">The locally verified credential.</param>
public sealed record ProfileAndCredential(SignalServiceProfile Profile, ExpiringProfileKeyCredential? Credential)
{
    /// <summary>Whether the caller requested a credential alongside the profile.</summary>
    public bool CredentialRequested { get; init; }
}

/// <summary>Plaintext fields to encrypt when setting the account's profile.</summary>
/// <param name="Name">The profile name.</param>
/// <param name="About">The optional about text.</param>
/// <param name="AboutEmoji">The optional about emoji.</param>
/// <param name="PaymentAddress">The encoded payments address, when supplied.</param>
/// <param name="SharePhoneNumber">Whether the profile allows sharing the account phone number.</param>
/// <param name="BadgeIds">The visible badge IDs.</param>
public sealed record ProfileFields(string? Name, string? About, string? AboutEmoji, ReadOnlyMemory<byte>? PaymentAddress,
    bool SharePhoneNumber, IReadOnlyList<string> BadgeIds);

/// <summary>Reads and writes encrypted profiles and checks remote public identity keys.</summary>
public sealed class ProfileService(SignalWebSocket authenticated, SignalWebSocket unauthenticated,
    ServerPublicParams server, TimeProvider? timeProvider = null)
{
    /// <summary>Fetches a profile, optionally using its version and requesting a verified credential.</summary>
    public async Task<ProfileAndCredential> GetProfileAsync(ServiceId serviceId, ProfileKey? key = null,
        bool requestCredential = false, SealedSendAuthorization? authorization = null, string? acceptedLanguages = null,
        CancellationToken cancellationToken = default)
    {
        string path = $"/v1/profile/{serviceId}";
        ProfileKeyCredentialRequestContext? context = null;
        if (key is not null)
        {
            if (serviceId.Kind != ServiceIdKind.Aci)
                throw new ArgumentException("Versioned profiles require an ACI.", nameof(serviceId));
            var aci = new Aci(serviceId.Uuid);
            path += "/" + key.GetVersion(aci);
            if (requestCredential)
            {
                context = ProfileKeyCredentialRequestContext.Create(aci, key, RandomNumberGenerator.GetBytes(32));
                path += "/" + Convert.ToHexStringLower(context.Request.Serialize()) + "?credentialType=expiringProfileKey";
            }
        }
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrEmpty(acceptedLanguages))
            headers.Add("Accept-Language", acceptedLanguages);
        ChatResponse response;
        if (authorization is not null)
        {
            if (authorization is { Header: { } header, Value: { } value })
                headers.Add(header, value);
            response = await unauthenticated.RequestAsync(HttpMethod.Get, path, headers: headers, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (response.StatusCode != 401)
                return Decode(response, context, requestCredential);
            if (authorization.Header is { } sentHeader)
                headers.Remove(sentHeader);
        }
        response = await authenticated.RequestAsync(HttpMethod.Get, path, headers: headers, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        return Decode(response, context, requestCredential);
    }

    /// <summary>Checks public identity key fingerprints and returns identities that have changed.</summary>
    public async Task<IReadOnlyDictionary<ServiceId, IdentityKey>> CheckIdentitiesAsync(
        IReadOnlyDictionary<ServiceId, IdentityKey> identities, CancellationToken cancellationToken = default)
    {
        var request = new
        {
            elements = identities.Select(pair => new
            {
                uuid = pair.Key.ToString(),
                fingerprint = Convert.ToBase64String(SHA256.HashData(pair.Value.Serialize()).AsSpan(0, 4))
            }).ToArray()
        };
        ChatResponse reply = await unauthenticated.SendJsonAsync(HttpMethod.Post,
            "/v1/profile/identity_check/batch", request, null, cancellationToken).ConfigureAwait(false);
        if (reply.StatusCode is not (200 or 202 or 204))
            throw LegacyServiceStatusException.Map(reply);
        var response = ServiceResponseMapper.ReadJson<IdentityCheckResponse>(reply.Body);
        var results = new Dictionary<ServiceId, IdentityKey>();
        try
        {
            foreach (var item in response.Elements ?? [])
            {
                if (item.Uuid is null || ServiceId.Parse(item.Uuid) is not { } address || !identities.ContainsKey(address) ||
                    !results.TryAdd(address, IdentityKey.Deserialize(ServiceResponseMapper.DecodeBase64(item.IdentityKey))))
                    throw new MalformedServiceResponseException("The response contains an invalid identity check result.");
            }
        }
        catch (Exception error) when (error is CurveException or FormatException or SignalProtocolException)
        {
            throw new MalformedServiceResponseException("The response contains a malformed identity key.", error);
        }
        return results;
    }

    /// <summary>Checks anonymously whether the account is registered for the given service identifier.</summary>
    public async Task<bool> AccountExistsAsync(ServiceId serviceId, CancellationToken cancellationToken = default)
    {
        ChatConnection connection = await unauthenticated.GetChatConnectionAsync(cancellationToken).ConfigureAwait(false);
        return await connection.AccountExistsAsync(serviceId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Encrypts and writes profile fields, returning the form when a new avatar will be uploaded.</summary>
    public async Task<AvatarUploadAttributes?> SetProfileAsync(Aci aci, ProfileKey key, ProfileFields fields,
        bool hasAvatar, bool keepAvatar, CancellationToken cancellationToken = default)
    {
        var cipher = new ProfileCipher(key);
        var request = new
        {
            version = key.GetVersion(aci).ToString(),
            name = cipher.EncryptName(fields.Name ?? ""),
            about = cipher.EncryptAbout(fields.About ?? ""),
            aboutEmoji = cipher.EncryptEmoji(fields.AboutEmoji ?? ""),
            paymentAddress = fields.PaymentAddress is { } payment ? cipher.EncryptPaymentAddress(payment.Span) : null,
            phoneNumberSharing = cipher.EncryptBoolean(fields.SharePhoneNumber),
            avatar = hasAvatar,
            sameAvatar = keepAvatar,
            commitment = key.GetCommitment(aci).Serialize(),
            badgeIds = fields.BadgeIds
        };
        ChatResponse response = await authenticated.SendJsonAsync(HttpMethod.Put, "/v1/profile", request, null,
            cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != 200)
            throw ProfileStatusException.Create(response);
        if (!hasAvatar || keepAvatar)
            return null;

        var form = ServiceResponseMapper.ReadJson<ProfileAvatarForm>(response.Body);
        if (form.Key is null || form.Credential is null || form.Acl is null || form.Algorithm is null ||
            form.Date is null || form.Policy is null || form.Signature is null)
            throw new MalformedServiceResponseException("The avatar upload form is incomplete.");
        return new AvatarUploadAttributes
        {
            Key = form.Key,
            Credential = form.Credential,
            Acl = form.Acl,
            Algorithm = form.Algorithm,
            Date = form.Date,
            Policy = form.Policy,
            Signature = form.Signature
        };
    }

    /// <summary>Encrypts a profile avatar and uploads it using the signed CDN 0 form.</summary>
    public Task<string> UploadAvatarAsync(CdnUploads uploads, AvatarUploadAttributes form, ProfileKey key, Stream avatar,
        string contentType, CancellationToken cancellationToken = default) =>
        UploadAvatarCoreAsync(uploads, form, key, avatar, contentType, cancellationToken);

    internal static async Task<string> UploadAvatarCoreAsync(CdnUploads uploads, AvatarUploadAttributes form, ProfileKey key, Stream avatar,
        string contentType, CancellationToken cancellationToken)
    {
        using var encrypted = new MemoryStream();
        using (var cipher = new ProfileCipherOutputStream(encrypted, key, leaveOpen: true))
        {
            try
            {
                await avatar.CopyToAsync(cipher, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                cipher.Abort();
                throw;
            }
        }

        return await uploads.UploadAvatarAsync(form, encrypted.GetBuffer().AsMemory(0, checked((int)encrypted.Length)),
            contentType, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Downloads and authenticates a profile avatar before returning its plaintext.</summary>
    public async Task<ProfileCipherInputStream> DownloadAvatarAsync(PushServiceSocket socket, string path,
        ProfileKey key, long maximumCiphertextSize, CancellationToken cancellationToken = default)
    {
        using var encrypted = new MemoryStream();
        await socket.DownloadProfileAvatarAsync(path, encrypted, maximumCiphertextSize, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        encrypted.Position = 0;
        return new ProfileCipherInputStream(encrypted, key, leaveOpen: true);
    }

    private ProfileAndCredential Decode(ChatResponse response, ProfileKeyCredentialRequestContext? context,
        bool requestCredential)
    {
        if (response.StatusCode is not (200 or 202 or 204))
            throw LegacyServiceStatusException.Map(response);
        var profile = ServiceResponseMapper.ReadJson<SignalServiceProfile>(response.Body);
        var result = new ProfileAndCredential(profile, null) { CredentialRequested = requestCredential };
        if (profile.Credential is null)
            return result;

        byte[] bytes;
        try
        {
            bytes = ServiceResponseMapper.DecodeBase64(profile.Credential);
        }
        catch (FormatException error)
        {
            throw new MalformedServiceResponseException("The profile credential is not valid base64.", error);
        }

        if (context is null)
            return result;

        ExpiringProfileKeyCredentialResponse credential;
        try
        {
            credential = ExpiringProfileKeyCredentialResponse.Deserialize(bytes);
        }
        catch (Exception error) when (error is FormatException or CryptographicException or System.IO.InvalidDataException)
        {
            Trace.TraceWarning("The profile contains an invalid credential response.");
            return result;
        }

        try
        {
            long now = (timeProvider ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
            return result with { Credential = context.Receive(server, credential, checked((ulong)now)) };
        }
        catch (Exception error) when (error is CryptographicException or System.IO.InvalidDataException)
        {
            Trace.TraceWarning("The profile credential could not be verified. Ignoring it.");
            return result;
        }
    }

    private sealed record IdentityCheckResponse(IReadOnlyList<IdentityCheckItem>? Elements);
    private sealed record IdentityCheckItem(string? Uuid, string? IdentityKey);
    private sealed record ProfileAvatarForm(string? Key, string? Credential, string? Acl, string? Algorithm,
        string? Date, string? Policy, string? Signature);
}
