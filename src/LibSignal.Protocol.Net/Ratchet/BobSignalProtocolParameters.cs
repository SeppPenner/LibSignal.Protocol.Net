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
    /// The keys Bob, the party whose pre key bundle the other party used, needs to initialize the session with
    /// <see cref="RatchetingSession.initializeSession(state.SessionState, BobSignalProtocolParameters)"/>.
    /// Create instances with <see cref="newBuilder"/>.
    /// </summary>
    public class BobSignalProtocolParameters
    {

        private readonly IdentityKeyPair ourIdentityKey;
        private readonly ECKeyPair ourSignedPreKey;
        private readonly May<ECKeyPair> ourOneTimePreKey;
        private readonly ECKeyPair ourRatchetKey;

        private readonly IdentityKey theirIdentityKey;
        private readonly ECPublicKey theirBaseKey;

        BobSignalProtocolParameters(IdentityKeyPair ourIdentityKey, ECKeyPair ourSignedPreKey,
                             ECKeyPair ourRatchetKey, May<ECKeyPair> ourOneTimePreKey,
                             IdentityKey theirIdentityKey, ECPublicKey theirBaseKey)
        {
            this.ourIdentityKey = ourIdentityKey;
            this.ourSignedPreKey = ourSignedPreKey;
            this.ourRatchetKey = ourRatchetKey;
            this.ourOneTimePreKey = ourOneTimePreKey;
            this.theirIdentityKey = theirIdentityKey;
            this.theirBaseKey = theirBaseKey;

            if (ourIdentityKey == null || ourSignedPreKey == null || ourRatchetKey == null ||
                ourOneTimePreKey == null || theirIdentityKey == null || theirBaseKey == null)
            {
                throw new Exception("Null value!");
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
        /// Gets our signed pre key pair that the remote party used from our pre key bundle.
        /// </summary>
        /// <returns>Our signed pre key pair.</returns>
        public ECKeyPair getOurSignedPreKey()
        {
            return ourSignedPreKey;
        }

        /// <summary>
        /// Gets our one-time pre key pair, if the remote party used one from our pre key bundle.
        /// </summary>
        /// <returns>Our one-time pre key pair, or no value.</returns>
        public May<ECKeyPair> getOurOneTimePreKey()
        {
            return ourOneTimePreKey;
        }

        /// <summary>
        /// Gets the long term identity key of the remote party (Alice).
        /// </summary>
        /// <returns>Their identity key.</returns>
        public IdentityKey getTheirIdentityKey()
        {
            return theirIdentityKey;
        }

        /// <summary>
        /// Gets the base key of the remote party, the ephemeral key Alice generated for the session setup.
        /// </summary>
        /// <returns>Their base key.</returns>
        public ECPublicKey getTheirBaseKey()
        {
            return theirBaseKey;
        }

        /// <summary>
        /// Creates a builder for <see cref="BobSignalProtocolParameters"/>.
        /// </summary>
        /// <returns>A new, empty builder.</returns>
        public static Builder newBuilder()
        {
            return new Builder();
        }

        /// <summary>
        /// Gets our ratchet key pair, which starts Bob's sending chain. When the session is set up from a pre key
        /// message this is our signed pre key.
        /// </summary>
        /// <returns>Our ratchet key pair.</returns>
        public ECKeyPair getOurRatchetKey()
        {
            return ourRatchetKey;
        }

        /// <summary>
        /// Builds a <see cref="BobSignalProtocolParameters"/> instance. Every setter returns the builder, so calls
        /// can be chained.
        /// </summary>
        public class Builder
        {
            private IdentityKeyPair ourIdentityKey;
            private ECKeyPair ourSignedPreKey;
            private May<ECKeyPair> ourOneTimePreKey;
            private ECKeyPair ourRatchetKey;

            private IdentityKey theirIdentityKey;
            private ECPublicKey theirBaseKey;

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
            /// Sets our signed pre key pair that the remote party used.
            /// </summary>
            /// <param name="ourSignedPreKey">Our signed pre key pair.</param>
            /// <returns>This builder.</returns>
            public Builder setOurSignedPreKey(ECKeyPair ourSignedPreKey)
            {
                this.ourSignedPreKey = ourSignedPreKey;
                return this;
            }

            /// <summary>
            /// Sets our optional one-time pre key pair that the remote party used.
            /// </summary>
            /// <param name="ourOneTimePreKey">Our one-time pre key pair, or no value if none was used.</param>
            /// <returns>This builder.</returns>
            public Builder setOurOneTimePreKey(May<ECKeyPair> ourOneTimePreKey)
            {
                this.ourOneTimePreKey = ourOneTimePreKey;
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
            /// Sets the base key of the remote party.
            /// </summary>
            /// <param name="theirBaseKey">Their base key.</param>
            /// <returns>This builder.</returns>
            public Builder setTheirBaseKey(ECPublicKey theirBaseKey)
            {
                this.theirBaseKey = theirBaseKey;
                return this;
            }

            /// <summary>
            /// Sets our ratchet key pair, which starts our sending chain.
            /// </summary>
            /// <param name="ourRatchetKey">Our ratchet key pair.</param>
            /// <returns>This builder.</returns>
            public Builder setOurRatchetKey(ECKeyPair ourRatchetKey)
            {
                this.ourRatchetKey = ourRatchetKey;
                return this;
            }

            /// <summary>
            /// Creates the parameters from the values set on this builder.
            /// </summary>
            /// <returns>The new parameters.</returns>
            /// <exception cref="Exception">Thrown when a required key was not set.</exception>
            public BobSignalProtocolParameters create()
            {
                return new BobSignalProtocolParameters(ourIdentityKey, ourSignedPreKey, ourRatchetKey,
                                                ourOneTimePreKey, theirIdentityKey, theirBaseKey);
            }
        }
    }
}
