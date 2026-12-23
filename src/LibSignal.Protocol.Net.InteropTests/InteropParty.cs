// SPDX-License-Identifier: AGPL-3.0-only

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;
using libsignal;
using libsignal.ecc;
using libsignal.groups;
using libsignal.groups.state;
using libsignal.protocol;
using libsignal.state;
using libsignal.state.impl;
using libsignal.util;

namespace libsignal_interop_test
{
    // System.Text.Json represents byte arrays as base64 strings on the wire.
    internal sealed record InteropPreKeyBundle(
        byte[] IdentityKey, uint RegistrationId, uint DeviceId,
        uint? PreKeyId, byte[] PreKey,
        uint SignedPreKeyId, byte[] SignedPreKey, byte[] SignedPreKeySignature,
        uint? KyberPreKeyId, byte[] KyberPreKey, byte[] KyberPreKeySignature);

    internal sealed record InteropCiphertext(uint Type, byte[] Ciphertext);

    internal sealed class OfficialParty
    {
        private OfficialParty(SignalProtocolAddress address, byte[] identityKey)
        {
            Address = address;
            IdentityKey = identityKey;
        }

        internal SignalProtocolAddress Address { get; }
        internal string Name => Address.Name;
        internal byte[] IdentityKey { get; }

        internal static async Task<OfficialParty> createAsync()
        {
            var address = new SignalProtocolAddress(Guid.NewGuid().ToString(), 1);
            JsonElement result = await Oracle.Instance.callAsync("createParty",
                new { address.Name, registrationId = 1001, address.DeviceId });
            return new OfficialParty(address, result.GetProperty("identityKey").GetBytesFromBase64());
        }

        internal Task<InteropPreKeyBundle> createPreKeyBundleAsync(uint preKeyId = 11, uint signedPreKeyId = 21,
            uint kyberPreKeyId = 31)
        {
            return Oracle.Instance.callAsync<InteropPreKeyBundle>("createPreKeyBundle",
                new { Name, preKeyId, signedPreKeyId, kyberPreKeyId });
        }

        internal Task processPreKeyBundleAsync(SignalProtocolAddress remoteAddress, InteropPreKeyBundle bundle)
        {
            return Oracle.Instance.callAsync("processPreKeyBundle", new { Name, remoteAddress, bundle });
        }

        internal Task<InteropCiphertext> encryptAsync(SignalProtocolAddress remoteAddress, byte[] plaintext)
        {
            return Oracle.Instance.callAsync<InteropCiphertext>("encrypt", new { Name, remoteAddress, plaintext });
        }

        internal async Task<byte[]> decryptAsync(SignalProtocolAddress remoteAddress, InteropCiphertext message)
        {
            JsonElement result = await Oracle.Instance.callAsync("decrypt",
                new { Name, remoteAddress, message.Type, message.Ciphertext });
            return result.GetProperty("plaintext").GetBytesFromBase64();
        }
    }

    internal sealed class NetParty
    {
        private const uint RegistrationId = 2002;
        private readonly InMemorySignalProtocolStore store;

        internal NetParty()
        {
            store = new InMemorySignalProtocolStore(Identity, RegistrationId);
        }

        internal IdentityKeyPair Identity { get; } = KeyHelper.generateIdentityKeyPair();
        internal SignalProtocolAddress Address { get; } = new(Guid.NewGuid().ToString(), 2);
        internal SenderKeyStore SenderKeys { get; } = new InMemorySenderKeyStore();

        internal InteropPreKeyBundle createPreKeyBundle(uint preKeyId = 11, uint signedPreKeyId = 21)
        {
            var preKey = new PreKeyRecord(preKeyId, Curve.generateKeyPair());
            SignedPreKeyRecord signedPreKey = KeyHelper.generateSignedPreKey(Identity, signedPreKeyId);
            store.StorePreKey(preKeyId, preKey);
            store.StoreSignedPreKey(signedPreKeyId, signedPreKey);
            return new InteropPreKeyBundle(Identity.getPublicKey().serialize(), RegistrationId, Address.DeviceId,
                preKeyId, preKey.getKeyPair().getPublicKey().serialize(),
                signedPreKeyId, signedPreKey.getKeyPair().getPublicKey().serialize(), signedPreKey.getSignature(),
                KyberPreKeyId: null, KyberPreKey: null, KyberPreKeySignature: null);
        }

        internal void processPreKeyBundle(SignalProtocolAddress remoteAddress, InteropPreKeyBundle bundle)
        {
            // Stage 3 will pass the Kyber fields to the PQXDH session builder.
            var preKey = bundle.PreKey == null ? null : Curve.decodePoint(bundle.PreKey, 0);
            var nativeBundle = new PreKeyBundle(bundle.RegistrationId, bundle.DeviceId, bundle.PreKeyId ?? 0, preKey,
                bundle.SignedPreKeyId, Curve.decodePoint(bundle.SignedPreKey, 0),
                bundle.SignedPreKeySignature, new IdentityKey(bundle.IdentityKey, 0));
            new SessionBuilder(store, remoteAddress).process(nativeBundle);
        }

        internal InteropCiphertext encrypt(SignalProtocolAddress remoteAddress, byte[] plaintext)
        {
            CiphertextMessage message = new SessionCipher(store, remoteAddress).encrypt(plaintext);
            return new InteropCiphertext(message.getType(), message.serialize());
        }

        internal byte[] decrypt(SignalProtocolAddress remoteAddress, InteropCiphertext message)
        {
            var cipher = new SessionCipher(store, remoteAddress);
            return message.Type switch
            {
                CiphertextMessage.PREKEY_TYPE => cipher.decrypt(new PreKeySignalMessage(message.Ciphertext)),
                CiphertextMessage.WHISPER_TYPE => cipher.decrypt(new SignalMessage(message.Ciphertext)),
                _ => throw new ArgumentOutOfRangeException(nameof(message), $"Unexpected message type {message.Type}.")
            };
        }

        private sealed class InMemorySenderKeyStore : SenderKeyStore
        {
            private readonly Dictionary<SenderKeyName, byte[]> records = new();

            /// <inheritdoc/>
            public void storeSenderKey(SenderKeyName name, SenderKeyRecord record) => records[name] = record.serialize();

            /// <inheritdoc/>
            public SenderKeyRecord loadSenderKey(SenderKeyName name)
            {
                return records.TryGetValue(name, out byte[] record)
                    ? new SenderKeyRecord(record)
                    : new SenderKeyRecord();
            }
        }
    }
}
