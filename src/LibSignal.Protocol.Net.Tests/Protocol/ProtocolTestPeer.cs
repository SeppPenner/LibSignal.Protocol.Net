// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/tests/support/mod.rs and test-support/src/client_stores.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Text;
using System.Threading.Tasks;
using LibSignal.Core;

namespace LibSignal.Protocol.Net.Tests.Protocol;

internal sealed class ProtocolTestPeer
{
    internal static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_750_000_000);
    internal IdentityKeyPair Identity { get; }
    internal ProtocolAddress Address { get; }
    internal InMemoryProtocolStore Store { get; }
    internal ISessionStore Sessions { get; }
    internal IIdentityKeyStore Identities { get; }
    private uint nextKey;

    internal ProtocolTestPeer(ProtocolAddress? address = null, IdentityKeyPair? identity = null, string? behavior = null)
    {
        Address = address ?? new ProtocolAddress(Guid.NewGuid().ToString(), new DeviceId(1));
        Identity = identity ?? IdentityKeyPair.Generate();
        Store = new InMemoryProtocolStore(Identity, 113);
        if (behavior is null)
        {
            Sessions = Store;
            Identities = Store;
        }
        else
        {
            var sessions = new ClientSessionStore();
            Sessions = sessions;
            Identities = new ClientIdentityStore(behavior, Address, Identity, sessions);
        }
    }

    internal async Task<PreKeyBundle> BundleAsync(bool oneTime = true)
    {
        uint id = nextKey++;
        var ephemeral = KeyPair.Generate();
        if (oneTime)
            await Store.SavePreKeyAsync(id, new PreKeyRecord(id, ephemeral));
        var signed = KeyPair.Generate();
        var signedRecord = new SignedPreKeyRecord(id, Timestamp.FromDateTimeOffset(Now), signed,
            Identity.PrivateKey.CalculateSignature(signed.PublicKey.Serialize()));
        var kyber = KyberPreKeyRecord.Generate(KemKeyType.Kyber1024, id, Identity.PrivateKey);
        await Store.SaveSignedPreKeyAsync(id, signedRecord);
        await Store.SaveKyberPreKeyAsync(id, kyber);
        return new PreKeyBundle(113, Address.DeviceId, oneTime ? (id, ephemeral.PublicKey) : null, id, signed.PublicKey,
            signedRecord.Signature.Span, id, kyber.PublicKey, kyber.Signature.Span, Identity.IdentityKey);
    }

    internal async Task InitiateAsync(ProtocolTestPeer recipient, bool oneTime = true) =>
        await Session.ProcessPreKeyBundleAsync(recipient.Address, Address, Sessions, Identities,
            await recipient.BundleAsync(oneTime), Now);

    internal Task<CiphertextMessage> SendAsync(ProtocolTestPeer recipient, string text, DateTimeOffset? now = null) =>
        SessionCipher.EncryptAsync(Encoding.UTF8.GetBytes(text), recipient.Address, Address, Sessions, Identities, now ?? Now);

    internal async Task<string> ReceiveAsync(ProtocolTestPeer sender, CiphertextMessage message) =>
        Encoding.UTF8.GetString(await SessionCipher.DecryptAsync(
            CiphertextMessage.Deserialize(message.MessageType, message.Serialize()), sender.Address, Address,
            Sessions, Identities, Store, Store, Store));

    internal async Task<SessionRecord> RecordAsync(ProtocolTestPeer peer) =>
        (await Sessions.LoadSessionAsync(peer.Address)) ?? throw new InvalidOperationException("Test session is missing.");

    internal async Task ArchiveAsync(ProtocolTestPeer peer)
    {
        var record = await RecordAsync(peer);
        record.ArchiveCurrentState();
        await Sessions.StoreSessionAsync(peer.Address, record);
    }

    internal static PreKeySignalMessage Rewrap(PreKeySignalMessage preKey, PublicKey? baseKey = null,
        IdentityKey? identity = null, SignalMessage? inner = null) =>
        PreKeySignalMessage.Create(preKey.MessageVersion, preKey.RegistrationId, preKey.PreKeyId,
            preKey.SignedPreKeyId, preKey.KyberPreKeyId is uint id && preKey.KyberCiphertext is { } ciphertext
                ? new KyberPayload(id, ciphertext.Span) : null, baseKey ?? preKey.BaseKey, identity ?? preKey.IdentityKey,
            inner ?? preKey.Message);
}
