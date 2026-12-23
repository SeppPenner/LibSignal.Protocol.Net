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
using libsignal.kdf;
using libsignal.util;
using System.Text;

namespace libsignal.ratchet
{
    /// <summary>
    /// The root key of the Diffie-Hellman ratchet. Every ratchet step mixes a new Diffie-Hellman shared secret
    /// into it and derives the next root key and a new chain key.
    /// </summary>
    public class RootKey
    {

        private readonly HKDF kdf;
        private readonly byte[] key;

        /// <summary>
        /// Initializes a new instance of the <see cref="RootKey"/> class.
        /// </summary>
        /// <param name="kdf">The HKDF variant of the session version.</param>
        /// <param name="key">The 32 byte root key.</param>
        public RootKey(HKDF kdf, byte[] key)
        {
            this.kdf = kdf;
            this.key = key;
        }

        /// <summary>
        /// Gets the raw root key.
        /// </summary>
        /// <returns>The 32 byte root key.</returns>
        public byte[] getKeyBytes()
        {
            return key;
        }

        /// <summary>
        /// Performs a Diffie-Hellman ratchet step: calculates the shared secret of the two ratchet keys and
        /// derives the next root key and a new chain key from it with HKDF, the current root key as salt and the
        /// info string "WhisperRatchet".
        /// </summary>
        /// <param name="theirRatchetKey">The current ratchet public key of the remote party.</param>
        /// <param name="ourRatchetKey">Our ratchet key pair.</param>
        /// <returns>The next root key and the new chain key, which starts at index 0.</returns>
        /// <exception cref="InvalidKeyException">Thrown when the key agreement fails because of an invalid
        /// key.</exception>
        public Pair<RootKey, ChainKey> createChain(ECPublicKey theirRatchetKey, ECKeyPair ourRatchetKey)
        {
            byte[] sharedSecret = Curve.calculateAgreement(theirRatchetKey, ourRatchetKey.getPrivateKey());
            byte[] derivedSecretBytes = kdf.deriveSecrets(sharedSecret, key, Encoding.UTF8.GetBytes("WhisperRatchet"), DerivedRootSecrets.SIZE);
            DerivedRootSecrets derivedSecrets = new DerivedRootSecrets(derivedSecretBytes);

            RootKey newRootKey = new RootKey(kdf, derivedSecrets.getRootKey());
            ChainKey newChainKey = new ChainKey(kdf, derivedSecrets.getChainKey(), 0);

            return new Pair<RootKey, ChainKey>(newRootKey, newChainKey);
        }
    }
}
