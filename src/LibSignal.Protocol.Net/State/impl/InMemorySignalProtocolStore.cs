/* 
 * Copyright (C) 2016 smndtrl, langboost
 * 
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * 
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

using System;
using System.Collections.Generic;

namespace libsignal.state.impl
{
    /// <summary>
    /// In-memory implementation of <see cref="SignalProtocolStore"/> that delegates to an
    /// <see cref="InMemoryIdentityKeyStore"/>, an <see cref="InMemoryPreKeyStore"/>, an
    /// <see cref="InMemorySessionStore"/> and an <see cref="InMemorySignedPreKeyStore"/>. Nothing is persisted, it
    /// is meant for tests and examples.
    /// </summary>
    public class InMemorySignalProtocolStore : SignalProtocolStore
    {

        private readonly InMemoryPreKeyStore preKeyStore = new InMemoryPreKeyStore();
        private readonly InMemorySessionStore sessionStore = new InMemorySessionStore();
        private readonly InMemorySignedPreKeyStore signedPreKeyStore = new InMemorySignedPreKeyStore();

        private readonly InMemoryIdentityKeyStore identityKeyStore;

        /// <summary>
        /// Initializes a new instance of the <see cref="InMemorySignalProtocolStore"/> class with empty pre key,
        /// signed pre key and session stores.
        /// </summary>
        /// <param name="identityKeyPair">The local identity key pair.</param>
        /// <param name="registrationId">The local registration ID.</param>
        public InMemorySignalProtocolStore(IdentityKeyPair identityKeyPair, uint registrationId)
        {
            this.identityKeyStore = new InMemoryIdentityKeyStore(identityKeyPair, registrationId);
        }


        /// <inheritdoc/>
        public IdentityKeyPair GetIdentityKeyPair()
        {
            return identityKeyStore.GetIdentityKeyPair();
        }


        /// <inheritdoc/>
        public uint GetLocalRegistrationId()
        {
            return identityKeyStore.GetLocalRegistrationId();
        }


        /// <inheritdoc/>
        public bool SaveIdentity(SignalProtocolAddress address, IdentityKey identityKey)
        {
            return identityKeyStore.SaveIdentity(address, identityKey);
        }


        /// <inheritdoc/>
        public bool IsTrustedIdentity(SignalProtocolAddress address, IdentityKey identityKey, Direction direction)
        {
            return identityKeyStore.IsTrustedIdentity(address, identityKey, direction);
        }


        /// <summary>
        /// Loads a local <see cref="PreKeyRecord"/> from the in-memory pre key store.
        /// </summary>
        /// <param name="preKeyId">The ID of the local pre key record.</param>
        /// <returns>The corresponding pre key record.</returns>
        /// <exception cref="Exception">when there is no corresponding pre key record or it cannot be read. Unlike
        /// <see cref="PreKeyStore.LoadPreKey(uint)"/> documents, the in-memory store wraps the
        /// <see cref="InvalidKeyIdException"/> into a plain <see cref="Exception"/> with the same message.</exception>
        public PreKeyRecord LoadPreKey(uint preKeyId)
        {
            return preKeyStore.LoadPreKey(preKeyId);
        }


        /// <inheritdoc/>
        public void StorePreKey(uint preKeyId, PreKeyRecord record)
        {
            preKeyStore.StorePreKey(preKeyId, record);
        }


        /// <inheritdoc/>
        public bool ContainsPreKey(uint preKeyId)
        {
            return preKeyStore.ContainsPreKey(preKeyId);
        }


        /// <inheritdoc/>
        public void RemovePreKey(uint preKeyId)
        {
            preKeyStore.RemovePreKey(preKeyId);
        }


        /// <inheritdoc/>
        public SessionRecord LoadSession(SignalProtocolAddress address)
        {
            return sessionStore.LoadSession(address);
        }


        /// <inheritdoc/>
        public List<uint> GetSubDeviceSessions(String name)
        {
            return sessionStore.GetSubDeviceSessions(name);
        }


        /// <inheritdoc/>
        public void StoreSession(SignalProtocolAddress address, SessionRecord record)
        {
            sessionStore.StoreSession(address, record);
        }


        /// <inheritdoc/>
        public bool ContainsSession(SignalProtocolAddress address)
        {
            return sessionStore.ContainsSession(address);
        }


        /// <inheritdoc/>
        public void DeleteSession(SignalProtocolAddress address)
        {
            sessionStore.DeleteSession(address);
        }


        /// <inheritdoc/>
        public void DeleteAllSessions(String name)
        {
            sessionStore.DeleteAllSessions(name);
        }


        /// <summary>
        /// Loads a local <see cref="SignedPreKeyRecord"/> from the in-memory signed pre key store.
        /// </summary>
        /// <param name="signedPreKeyId">The ID of the local signed pre key record.</param>
        /// <returns>The corresponding signed pre key record.</returns>
        /// <exception cref="Exception">when there is no corresponding signed pre key record or it cannot be read.
        /// Unlike <see cref="SignedPreKeyStore.LoadSignedPreKey(uint)"/> documents, the in-memory store wraps the
        /// <see cref="InvalidKeyIdException"/> into a plain <see cref="Exception"/> with the same message.</exception>
        public SignedPreKeyRecord LoadSignedPreKey(uint signedPreKeyId)
        {
            return signedPreKeyStore.LoadSignedPreKey(signedPreKeyId);
        }


        /// <inheritdoc/>
        public List<SignedPreKeyRecord> LoadSignedPreKeys()
        {
            return signedPreKeyStore.LoadSignedPreKeys();
        }


        /// <inheritdoc/>
        public void StoreSignedPreKey(uint signedPreKeyId, SignedPreKeyRecord record)
        {
            signedPreKeyStore.StoreSignedPreKey(signedPreKeyId, record);
        }


        /// <inheritdoc/>
        public bool ContainsSignedPreKey(uint signedPreKeyId)
        {
            return signedPreKeyStore.ContainsSignedPreKey(signedPreKeyId);
        }


        /// <inheritdoc/>
        public void RemoveSignedPreKey(uint signedPreKeyId)
        {
            signedPreKeyStore.RemoveSignedPreKey(signedPreKeyId);
        }

        /// <inheritdoc/>
        public IdentityKey GetIdentity(SignalProtocolAddress address)
        {
            return identityKeyStore.GetIdentity(address);
        }
    }
}
