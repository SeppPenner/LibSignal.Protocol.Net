// Copyright 2020-2021 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/group_cipher.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Protocol.Proto.Storage;

namespace LibSignal.Protocol;

/// <summary>Manages sender keys and encrypts or decrypts Signal group messages.</summary>
public static class GroupCipher
{
    /// <summary>Creates a distribution message from the current sender key, generating it if needed.</summary>
    public static async Task<SenderKeyDistributionMessage> CreateDistributionAsync(ProtocolAddress sender,
        Guid distributionId, ISenderKeyStore store, RandomNumberGenerator? random = null)
    {
        using var operation = await StoreOperation.EnterAsync(store).ConfigureAwait(false);
        var record = await store.LoadSenderKeyAsync(sender, distributionId).ConfigureAwait(false);
        if (record is null)
        {
            record = new SenderKeyRecord();
            byte[] identifier = new byte[4];
            byte[] seed = new byte[32];
            KemEncoding.FillRandom(random, identifier);
            KemEncoding.FillRandom(random, seed);
            uint chainId = BinaryPrimitives.ReadUInt32LittleEndian(identifier) >> 1;
            var signingKey = KeyPair.Generate(random);
            SenderKeys.Add(record, MessageEncoding.SenderKeyVersion, chainId, 0, seed,
                signingKey.PublicKey, signingKey.PrivateKey);
            CryptographicOperations.ZeroMemory(seed);
            await store.StoreSenderKeyAsync(sender, distributionId, record).ConfigureAwait(false);
        }

        var state = Active(record, distributionId);
        var chain = state.SenderChainKey ?? throw InvalidSession(distributionId);
        return SenderKeyDistributionMessage.Create(ReadVersion(state, distributionId), distributionId, state.ChainId,
            chain.Iteration, chain.Seed.Span, ReadSigningKey(state, distributionId));
    }

    /// <summary>Saves a sender key distribution received from the given address.</summary>
    public static async Task ProcessDistributionAsync(ProtocolAddress sender, SenderKeyDistributionMessage message,
        ISenderKeyStore store)
    {
        using var operation = await StoreOperation.EnterAsync(store).ConfigureAwait(false);
        var record = await store.LoadSenderKeyAsync(sender, message.DistributionId).ConfigureAwait(false) ?? new();
        SenderKeys.Add(record, message.MessageVersion, message.ChainId, message.Iteration,
            message.ChainKey.Span, message.SigningKey, null);
        await store.StoreSenderKeyAsync(sender, message.DistributionId, record).ConfigureAwait(false);
    }

    /// <summary>Encrypts and signs a group message using the current sender key.</summary>
    public static async Task<SenderKeyMessage> EncryptAsync(ISenderKeyStore store, ProtocolAddress sender,
        Guid distributionId, ReadOnlyMemory<byte> plaintext, RandomNumberGenerator? random = null)
    {
        using var operation = await StoreOperation.EnterAsync(store).ConfigureAwait(false);
        var record = await store.LoadSenderKeyAsync(sender, distributionId).ConfigureAwait(false) ??
            throw MissingState(distributionId);
        var state = Active(record, distributionId);
        byte version = ReadVersion(state, distributionId);
        var chain = state.SenderChainKey ?? throw InvalidSession(distributionId);
        var (key, iv) = SenderKeys.Derive(SenderKeys.MessageKey(chain));
        byte[] ciphertext = Aes256Cbc.Encrypt(plaintext.Span, key, iv);

        PrivateKey signingKey;
        try
        {
            signingKey = PrivateKey.Deserialize((state.SenderSigningKey ??
                throw InvalidSession(distributionId)).Private.Span);
        }
        catch (CurveException exception)
        {
            throw InvalidSession(distributionId, exception);
        }

        var message = SenderKeyMessage.Create(version, distributionId, state.ChainId, chain.Iteration, ciphertext,
            signingKey, random);
        state.SenderChainKey = SenderKeys.Advance(chain);
        await store.StoreSenderKeyAsync(sender, distributionId, record).ConfigureAwait(false);
        return message;
    }

    /// <summary>Authenticates and decrypts a serialized group message from the given sender.</summary>
    public static async Task<byte[]> DecryptAsync(ReadOnlyMemory<byte> serialized, ISenderKeyStore store, ProtocolAddress sender)
    {
        var message = SenderKeyMessage.Deserialize(serialized.Span);
        using var operation = await StoreOperation.EnterAsync(store).ConfigureAwait(false);
        var id = message.DistributionId;
        var record = await store.LoadSenderKeyAsync(sender, id).ConfigureAwait(false) ?? throw MissingState(id);
        var state = SenderKeys.Find(record, message.ChainId) ?? throw MissingState(id);
        if (message.MessageVersion != SenderKeys.Version(state))
            throw new SignalProtocolException(SignalProtocolError.UnrecognizedMessageVersion,
                $"Unrecognized sender key message version {message.MessageVersion}.");
        if (!message.VerifySignature(ReadSigningKey(state, id)))
            throw new SignalProtocolException(SignalProtocolError.SignatureValidationFailed, "Invalid sender key signature.");

        var chain = state.SenderChainKey ?? throw InvalidSession(id);
        var (key, iv) = SenderKeys.Derive(SenderKeys.Consume(state, chain, message.Iteration));
        byte[] plaintext;
        try
        {
            plaintext = Aes256Cbc.Decrypt(message.Ciphertext.Span, key, iv);
        }
        catch (CryptographicException exception)
        {
            throw Session.InvalidMessage("Group message decryption failed.", exception);
        }
        await store.StoreSenderKeyAsync(sender, id, record).ConfigureAwait(false);
        return plaintext;
    }

    private static SenderKeyStateStructure Active(SenderKeyRecord record, Guid id) =>
        record.Structure.SenderKeyStates.Count == 0 ? throw InvalidSession(id) : record.Structure.SenderKeyStates[0];

    private static byte ReadVersion(SenderKeyStateStructure state, Guid id) =>
        SenderKeys.Version(state) is uint version && version <= byte.MaxValue ? (byte)version : throw InvalidSession(id);

    private static PublicKey ReadSigningKey(SenderKeyStateStructure state, Guid id)
    {
        try
        {
            return PublicKey.Deserialize((state.SenderSigningKey ?? throw InvalidSession(id)).Public.Span);
        }
        catch (CurveException exception)
        {
            throw InvalidSession(id, exception);
        }
    }

    private static SignalProtocolException MissingState(Guid id) =>
        new(SignalProtocolError.NoSenderKeyState, $"No sender key state for distribution {id}.");

    private static SignalProtocolException InvalidSession(Guid id, Exception? inner = null) =>
        new(SignalProtocolError.InvalidSenderKeySession, $"Invalid sender key state for distribution {id}.", inner);
}
