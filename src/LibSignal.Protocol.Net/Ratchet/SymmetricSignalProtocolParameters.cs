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
using System;

namespace libsignal.ratchet
{
    /// <summary>
    /// The keys for a symmetric session setup, in which both parties contributed a base key and a ratchet key.
    /// <see cref="RatchetingSession.initializeSession(state.SessionState, SymmetricSignalProtocolParameters)"/>
    /// derives the Alice and Bob roles from the order of the base keys. Create instances with
    /// <see cref="newBuilder"/>.
    /// </summary>
    public class SymmetricSignalProtocolParameters
    {

        private readonly ECKeyPair       ourBaseKey;
  private readonly ECKeyPair       ourRatchetKey;
  private readonly IdentityKeyPair ourIdentityKey;

  private readonly ECPublicKey     theirBaseKey;
  private readonly ECPublicKey     theirRatchetKey;
  private readonly IdentityKey     theirIdentityKey;

  SymmetricSignalProtocolParameters(ECKeyPair ourBaseKey, ECKeyPair ourRatchetKey,
                             IdentityKeyPair ourIdentityKey, ECPublicKey theirBaseKey,
                             ECPublicKey theirRatchetKey, IdentityKey theirIdentityKey)
        {
            this.ourBaseKey = ourBaseKey;
            this.ourRatchetKey = ourRatchetKey;
            this.ourIdentityKey = ourIdentityKey;
            this.theirBaseKey = theirBaseKey;
            this.theirRatchetKey = theirRatchetKey;
            this.theirIdentityKey = theirIdentityKey;

            if (ourBaseKey == null || ourRatchetKey == null || ourIdentityKey == null ||
                theirBaseKey == null || theirRatchetKey == null || theirIdentityKey == null)
            {
                throw new Exception("Null values!");
            }
        }

        /// <summary>
        /// Gets our base key, the ephemeral key pair generated for the session setup.
        /// </summary>
        /// <returns>Our base key pair.</returns>
        public ECKeyPair getOurBaseKey()
        {
            return ourBaseKey;
        }

        /// <summary>
        /// Gets our ratchet key pair, used as the sending ratchet key if we take the role of Bob.
        /// </summary>
        /// <returns>Our ratchet key pair.</returns>
        public ECKeyPair getOurRatchetKey()
        {
            return ourRatchetKey;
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
        /// Gets the base key of the remote party.
        /// </summary>
        /// <returns>Their base key.</returns>
        public ECPublicKey getTheirBaseKey()
        {
            return theirBaseKey;
        }

        /// <summary>
        /// Gets the ratchet key of the remote party, used for our first receiving chain if we take the role of
        /// Alice.
        /// </summary>
        /// <returns>Their ratchet key.</returns>
        public ECPublicKey getTheirRatchetKey()
        {
            return theirRatchetKey;
        }

        /// <summary>
        /// Gets the long term identity key of the remote party.
        /// </summary>
        /// <returns>Their identity key.</returns>
        public IdentityKey getTheirIdentityKey()
        {
            return theirIdentityKey;
        }

        /// <summary>
        /// Creates a builder for <see cref="SymmetricSignalProtocolParameters"/>.
        /// </summary>
        /// <returns>A new, empty builder.</returns>
        public static Builder newBuilder()
        {
            return new Builder();
        }

        /// <summary>
        /// Builds a <see cref="SymmetricSignalProtocolParameters"/> instance. Every setter returns the builder, so
        /// calls can be chained.
        /// </summary>
        public class Builder
        {
            private ECKeyPair ourBaseKey;
            private ECKeyPair ourRatchetKey;
            private IdentityKeyPair ourIdentityKey;

            private ECPublicKey theirBaseKey;
            private ECPublicKey theirRatchetKey;
            private IdentityKey theirIdentityKey;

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
            /// Sets our ratchet key pair.
            /// </summary>
            /// <param name="ourRatchetKey">Our ratchet key pair.</param>
            /// <returns>This builder.</returns>
            public Builder setOurRatchetKey(ECKeyPair ourRatchetKey)
            {
                this.ourRatchetKey = ourRatchetKey;
                return this;
            }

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
            /// Sets the ratchet key of the remote party.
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
            /// Creates the parameters from the values set on this builder.
            /// </summary>
            /// <returns>The new parameters.</returns>
            /// <exception cref="Exception">Thrown when a key was not set.</exception>
            public SymmetricSignalProtocolParameters create()
            {
                return new SymmetricSignalProtocolParameters(ourBaseKey, ourRatchetKey, ourIdentityKey,
                                                      theirBaseKey, theirRatchetKey, theirIdentityKey);
            }
        }
    }
}
