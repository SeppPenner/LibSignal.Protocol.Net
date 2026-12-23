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

using libsignal.ecc;
using Strilanc.Value;
using System;

namespace libsignal.ratchet
{
    /// <summary>
    /// The keys Alice, the party that starts a session from the other party's pre key bundle, needs to
    /// initialize the session with <see cref="RatchetingSession.initializeSession(state.SessionState, AliceSignalProtocolParameters)"/>.
    /// Create instances with <see cref="newBuilder"/>.
    /// </summary>
    public class AliceSignalProtocolParameters
    {

        private readonly IdentityKeyPair ourIdentityKey;
        private readonly ECKeyPair ourBaseKey;

        private readonly IdentityKey theirIdentityKey;
        private readonly ECPublicKey theirSignedPreKey;
        private readonly May<ECPublicKey> theirOneTimePreKey;
        private readonly ECPublicKey theirRatchetKey;

        private AliceSignalProtocolParameters(IdentityKeyPair ourIdentityKey, ECKeyPair ourBaseKey,
                                       IdentityKey theirIdentityKey, ECPublicKey theirSignedPreKey,
                                       ECPublicKey theirRatchetKey, May<ECPublicKey> theirOneTimePreKey)
        {
            this.ourIdentityKey = ourIdentityKey;
            this.ourBaseKey = ourBaseKey;
            this.theirIdentityKey = theirIdentityKey;
            this.theirSignedPreKey = theirSignedPreKey;
            this.theirRatchetKey = theirRatchetKey;
            this.theirOneTimePreKey = theirOneTimePreKey;

            if (ourIdentityKey == null || ourBaseKey == null || theirIdentityKey == null ||
                theirSignedPreKey == null || theirRatchetKey == null || theirOneTimePreKey == null)
            {
                throw new Exception("Null values!");
            }
        }

        /// <summary>
        /// Gets our long term identity key pair.
        /// </summary>
        /// <returns>Our identity key pair.</returns>
        public IdentityKeyPair getOurIdentityKey()
        {
            return ourIdentityKey;
        }

        /// <summary>
        /// Gets our base key, the ephemeral key pair Alice generates for the session setup.
        /// </summary>
        /// <returns>Our base key pair.</returns>
        public ECKeyPair getOurBaseKey()
        {
            return ourBaseKey;
        }

        /// <summary>
        /// Gets the long term identity key of the remote party (Bob).
        /// </summary>
        /// <returns>Their identity key.</returns>
        public IdentityKey getTheirIdentityKey()
        {
            return theirIdentityKey;
        }

        /// <summary>
        /// Gets the signed pre key of the remote party from its pre key bundle.
        /// </summary>
        /// <returns>Their signed pre key.</returns>
        public ECPublicKey getTheirSignedPreKey()
        {
            return theirSignedPreKey;
        }

        /// <summary>
        /// Gets the one-time pre key of the remote party from its pre key bundle, if the bundle contained one.
        /// </summary>
        /// <returns>Their one-time pre key, or no value.</returns>
        public May<ECPublicKey> getTheirOneTimePreKey()
        {
            return theirOneTimePreKey;
        }

        /// <summary>
        /// Creates a builder for <see cref="AliceSignalProtocolParameters"/>.
        /// </summary>
        /// <returns>A new, empty builder.</returns>
        public static Builder newBuilder()
        {
            return new Builder();
        }

        /// <summary>
        /// Gets the ratchet key of the remote party, which starts Alice's first receiving chain. When the session
        /// is built from a pre key bundle this is Bob's signed pre key.
        /// </summary>
        /// <returns>Their ratchet key.</returns>
        public ECPublicKey getTheirRatchetKey()
        {
            return theirRatchetKey;
        }

        /// <summary>
        /// Builds an <see cref="AliceSignalProtocolParameters"/> instance. Every setter returns the builder, so
        /// calls can be chained.
        /// </summary>
        public class Builder
        {
            private IdentityKeyPair ourIdentityKey;
            private ECKeyPair ourBaseKey;

            private IdentityKey theirIdentityKey;
            private ECPublicKey theirSignedPreKey;
            private ECPublicKey theirRatchetKey;
            private May<ECPublicKey> theirOneTimePreKey;

            /// <summary>
            /// Sets our long term identity key pair.
            /// </summary>
            /// <param name="ourIdentityKey">Our identity key pair.</param>
            /// <returns>This builder.</returns>
            public Builder setOurIdentityKey(IdentityKeyPair ourIdentityKey)
            {
                this.ourIdentityKey = ourIdentityKey;
                return this;
            }

            /// <summary>
            /// Sets our base key, the ephemeral key pair generated for the session setup.
            /// </summary>
            /// <param name="ourBaseKey">Our base key pair.</param>
            /// <returns>This builder.</returns>
            public Builder setOurBaseKey(ECKeyPair ourBaseKey)
            {
                this.ourBaseKey = ourBaseKey;
                return this;
            }

            /// <summary>
            /// Sets the ratchet key of the remote party, which starts our first receiving chain.
            /// </summary>
            /// <param name="theirRatchetKey">Their ratchet key.</param>
            /// <returns>This builder.</returns>
            public Builder setTheirRatchetKey(ECPublicKey theirRatchetKey)
            {
                this.theirRatchetKey = theirRatchetKey;
                return this;
            }

            /// <summary>
            /// Sets the long term identity key of the remote party.
            /// </summary>
            /// <param name="theirIdentityKey">Their identity key.</param>
            /// <returns>This builder.</returns>
            public Builder setTheirIdentityKey(IdentityKey theirIdentityKey)
            {
                this.theirIdentityKey = theirIdentityKey;
                return this;
            }

            /// <summary>
            /// Sets the signed pre key of the remote party.
            /// </summary>
            /// <param name="theirSignedPreKey">Their signed pre key.</param>
            /// <returns>This builder.</returns>
            public Builder setTheirSignedPreKey(ECPublicKey theirSignedPreKey)
            {
                this.theirSignedPreKey = theirSignedPreKey;
                return this;
            }

            /// <summary>
            /// Sets the optional one-time pre key of the remote party.
            /// </summary>
            /// <param name="theirOneTimePreKey">Their one-time pre key, or no value if the pre key bundle had
            /// none.</param>
            /// <returns>This builder.</returns>
            public Builder setTheirOneTimePreKey(May<ECPublicKey> theirOneTimePreKey)
            {
                this.theirOneTimePreKey = theirOneTimePreKey;
                return this;
            }

            /// <summary>
            /// Creates the parameters from the values set on this builder.
            /// </summary>
            /// <returns>The new parameters.</returns>
            /// <exception cref="Exception">Thrown when a required key was not set.</exception>
            public AliceSignalProtocolParameters create()
            {
                return new AliceSignalProtocolParameters(ourIdentityKey, ourBaseKey, theirIdentityKey,
                                                  theirSignedPreKey, theirRatchetKey, theirOneTimePreKey);
            }
        }
    }
}
