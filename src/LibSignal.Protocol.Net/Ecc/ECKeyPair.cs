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

namespace libsignal.ecc
{
    /// <summary>
    /// An elliptic curve key pair, a public key together with its private key.
    /// </summary>
    public class ECKeyPair
    {

        private readonly ECPublicKey publicKey;
        private readonly ECPrivateKey privateKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="ECKeyPair"/> class.
        /// </summary>
        /// <param name="publicKey">The public key.</param>
        /// <param name="privateKey">The private key that belongs to <paramref name="publicKey"/>.</param>
        public ECKeyPair(ECPublicKey publicKey, ECPrivateKey privateKey)
        {
            this.publicKey = publicKey;
            this.privateKey = privateKey;
        }

        /// <summary>
        /// Gets the public key of the pair.
        /// </summary>
        /// <returns>The public key.</returns>
        public ECPublicKey getPublicKey()
        {
            return publicKey;
        }

        /// <summary>
        /// Gets the private key of the pair.
        /// </summary>
        /// <returns>The private key.</returns>
        public ECPrivateKey getPrivateKey()
        {
            return privateKey;
        }
    }
}
