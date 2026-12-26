// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/crypto/SignalSessionBuilder.java,
// SignalSessionCipher.java, SignalGroupSessionBuilder.java, SignalGroupCipher.java, SignalSealedSessionCipher.java
// and Crypto.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Protocol;

namespace LibSignal.Service.Crypto;

/// <summary>Processes prekey bundles for a local and remote service device.</summary>
public sealed class SignalSessionBuilder(ProtocolAddress local, ProtocolAddress remote, IProtocolStore store)
{
    /// <summary>Initiates or refreshes the session using a remote prekey bundle.</summary>
    public Task ProcessAsync(PreKeyBundle bundle, DateTimeOffset now) =>
        SessionCipher.InitiateSessionAsync(remote, local, store, bundle, now);
}

/// <summary>Applies libsignal session operations to a bound pair of local and remote devices.</summary>
public sealed class SignalSessionCipher(ProtocolAddress local, ProtocolAddress remote, IProtocolStore store)
{
    /// <summary>Encrypts transport-padded content using the current session.</summary>
    public Task<CiphertextMessage> EncryptAsync(ReadOnlyMemory<byte> padded, DateTimeOffset now) =>
        SessionCipher.EncryptAsync(padded, remote, local, store, now);

    /// <summary>Authenticates and decrypts a regular or prekey session message.</summary>
    public Task<byte[]> DecryptAsync(CiphertextMessage message) => SessionCipher.DecryptAsync(message, remote, local, store);

    /// <summary>Returns the current remote registration identifier.</summary>
    public async Task<uint> GetRemoteRegistrationIdAsync() => (await LoadAsync().ConfigureAwait(false)).RemoteRegistrationId;

    /// <summary>Returns the current session's wire version.</summary>
    public async Task<uint> GetSessionVersionAsync() => (await LoadAsync().ConfigureAwait(false)).SessionVersion;

    private async Task<SessionRecord> LoadAsync() => await store.LoadSessionAsync(remote).ConfigureAwait(false)
        ?? throw new SignalProtocolException(SignalProtocolError.SessionNotFound, "Missing destination session.");
}

/// <summary>Creates and consumes sender-key distribution messages.</summary>
public sealed class SignalGroupSessionBuilder(ISenderKeyStore store)
{
    /// <summary>Creates a distribution message from the sender-key state of the given device.</summary>
    public Task<SenderKeyDistributionMessage> CreateAsync(ProtocolAddress sender, Guid distributionId) =>
        GroupCipher.CreateDistributionAsync(sender, distributionId, store);

    /// <summary>Processes a received sender-key distribution message.</summary>
    public Task ProcessAsync(ProtocolAddress sender, SenderKeyDistributionMessage message) =>
        GroupCipher.ProcessDistributionAsync(sender, message, store);
}

/// <summary>Applies sender-key cipher operations to the bound device.</summary>
public sealed class SignalGroupCipher(ProtocolAddress sender, ISenderKeyStore store)
{
    /// <summary>Encrypts transport-padded content for the selected distribution.</summary>
    public Task<SenderKeyMessage> EncryptAsync(Guid distributionId, ReadOnlyMemory<byte> padded) =>
        GroupCipher.EncryptAsync(store, sender, distributionId, padded);

    /// <summary>Authenticates and decrypts the incoming sender-key message.</summary>
    public Task<byte[]> DecryptAsync(ReadOnlyMemory<byte> serialized) => GroupCipher.DecryptAsync(serialized, store, sender);
}

/// <summary>Wraps existing Signal ciphertext in sealed sender envelopes.</summary>
public sealed class SignalSealedSessionCipher(IIdentityKeyStore identities)
{
    /// <summary>Seals content for a single recipient.</summary>
    public Task<byte[]> EncryptAsync(ProtocolAddress destination, UnidentifiedSenderMessageContent content) =>
        SealedSender.EncryptFromUsmcAsync(destination, content, identities);

    /// <summary>Seals content for multiple recipients using their current session records.</summary>
    public Task<byte[]> EncryptMultiRecipientAsync(IReadOnlyList<ProtocolAddress> destinations, IReadOnlyList<SessionRecord> sessions,
        UnidentifiedSenderMessageContent content, IReadOnlyList<ServiceId>? excluded = null) =>
        SealedSender.EncryptMultiRecipientAsync(destinations, sessions, excluded ?? [], content, identities);

    /// <summary>Extracts sealed sender content. Validate its sender certificate before processing the inner ciphertext.</summary>
    public Task<UnidentifiedSenderMessageContent> OpenAsync(ReadOnlyMemory<byte> ciphertext) =>
        SealedSender.DecryptToUsmcAsync(ciphertext, identities);
}

/// <summary>Common cryptographic derivations used by the Signal service layer.</summary>
public static class ServiceCrypto
{
    /// <summary>Derives key bytes using HKDF-SHA256 with the supplied salt and information.</summary>
    public static byte[] Hkdf(ReadOnlySpan<byte> inputKeyMaterial, ReadOnlySpan<byte> info, int outputLength,
        ReadOnlySpan<byte> salt = default)
    {
        if (outputLength == 0)
            return [];
        var result = new byte[outputLength];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, result, salt, info);
        return result;
    }

    /// <summary>Maps a wire content hint to the behavior understood by this service version.</summary>
    public static ContentHint GetContentHint(uint type) => type switch
    {
        (uint)ContentHint.Resendable => ContentHint.Resendable,
        (uint)ContentHint.Implicit => ContentHint.Implicit,
        _ => ContentHint.Default
    };
}
