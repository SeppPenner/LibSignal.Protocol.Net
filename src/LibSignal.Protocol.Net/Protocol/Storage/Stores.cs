// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/storage/traits.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Threading.Tasks;
using LibSignal.Core;

namespace LibSignal.Protocol;

/// <summary>The role of a peer identity for a trust check.</summary>
public enum IdentityDirection
{
    /// <summary>The peer is the recipient of an outgoing message.</summary>
    Sending,
    /// <summary>The peer is the sender of an incoming message.</summary>
    Receiving,
}

/// <summary>The result of saving a remote identity key.</summary>
public enum IdentityChange
{
    /// <summary>The key was saved for the first time or was already known.</summary>
    NewOrUnchanged,
    /// <summary>The address previously had a different key.</summary>
    ReplacedExisting,
}

/// <summary>Asynchronous storage for local and trusted remote identities.</summary>
public interface IIdentityKeyStore
{
    /// <summary>Gets this device's identity key pair.</summary>
    Task<IdentityKeyPair> GetIdentityKeyPairAsync();

    /// <summary>Gets this device's registration identifier.</summary>
    Task<uint> GetLocalRegistrationIdAsync();

    /// <summary>Saves a remote identity and returns whether it replaced a different key.</summary>
    Task<IdentityChange> SaveIdentityAsync(ProtocolAddress address, IdentityKey identity);

    /// <summary>Checks trust for the specified address and direction.</summary>
    Task<bool> IsTrustedIdentityAsync(ProtocolAddress address, IdentityKey identity, IdentityDirection direction);

    /// <summary>Gets the saved identity, if present.</summary>
    Task<IdentityKey?> GetIdentityAsync(ProtocolAddress address);

    /// <summary>Records an identity used to decrypt on an archived session.</summary>
    Task RecordReceivedIdentityAsync(ProtocolAddress address, IdentityKey identity) => Task.CompletedTask;
}

/// <summary>Asynchronous storage for one-time Curve25519 prekeys.</summary>
public interface IPreKeyStore
{
    /// <summary>Loads the one-time prekey.</summary>
    Task<PreKeyRecord> GetPreKeyAsync(uint id);

    /// <summary>Stores the one-time prekey.</summary>
    Task SavePreKeyAsync(uint id, PreKeyRecord record);

    /// <summary>Removes a consumed one-time prekey.</summary>
    Task RemovePreKeyAsync(uint id);
}

/// <summary>Asynchronous storage for signed Curve25519 prekeys.</summary>
public interface ISignedPreKeyStore
{
    /// <summary>Loads the signed prekey.</summary>
    Task<SignedPreKeyRecord> GetSignedPreKeyAsync(uint id);

    /// <summary>Stores the signed prekey.</summary>
    Task SaveSignedPreKeyAsync(uint id, SignedPreKeyRecord record);
}

/// <summary>Asynchronous storage for signed KEM prekeys.</summary>
public interface IKyberPreKeyStore
{
    /// <summary>Loads the KEM prekey.</summary>
    Task<KyberPreKeyRecord> GetKyberPreKeyAsync(uint id);

    /// <summary>Stores the KEM prekey.</summary>
    Task SaveKyberPreKeyAsync(uint id, KyberPreKeyRecord record);

    /// <summary>Records the use of a KEM prekey so that it can be removed or checked for replay.</summary>
    Task MarkKyberPreKeyUsedAsync(uint id, uint signedPreKeyId, PublicKey baseKey);
}

/// <summary>Asynchronous storage for remote device sessions.</summary>
public interface ISessionStore
{
    /// <summary>Loads a detached session record, if present.</summary>
    Task<SessionRecord?> LoadSessionAsync(ProtocolAddress address);

    /// <summary>Stores the session record for an address.</summary>
    Task StoreSessionAsync(ProtocolAddress address, SessionRecord record);
}

/// <summary>Asynchronous storage for group sender keys.</summary>
public interface ISenderKeyStore
{
    /// <summary>Loads a detached sender key record, if present.</summary>
    Task<SenderKeyRecord?> LoadSenderKeyAsync(ProtocolAddress sender, Guid distributionId);

    /// <summary>Stores a sender key record for the given address and distribution UUID.</summary>
    Task StoreSenderKeyAsync(ProtocolAddress sender, Guid distributionId, SenderKeyRecord record);
}

/// <summary>The stores used by individual Signal sessions.</summary>
public interface IProtocolStore :
    IIdentityKeyStore, IPreKeyStore, ISignedPreKeyStore, IKyberPreKeyStore, ISessionStore
{
}
