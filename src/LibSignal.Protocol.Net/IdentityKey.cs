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
using libsignal.ecc;

namespace libsignal
{
    /// <summary>
    /// A class for representing an identity key.
    /// </summary>
    public class IdentityKey
    {
        private ECPublicKey publicKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="IdentityKey"/> class from a public key.
        /// </summary>
        /// <param name="publicKey">The public key of the identity key pair.</param>
        public IdentityKey(ECPublicKey publicKey)
        {
            this.publicKey = publicKey;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="IdentityKey"/> class by decoding a serialized public key,
        /// a key type byte followed by the key bytes.
        /// </summary>
        /// <param name="bytes">The buffer that contains the serialized public key.</param>
        /// <param name="offset">The offset of the serialized key in <paramref name="bytes"/>.</param>
        /// <exception cref="InvalidKeyException">Thrown when the serialized key cannot be decoded.</exception>
        public IdentityKey(byte[] bytes, int offset)
        {
            this.publicKey = Curve.decodePoint(bytes, offset);
        }

        /// <summary>
        /// Gets the public key this identity key wraps.
        /// </summary>
        /// <returns>The public key.</returns>
        public ECPublicKey getPublicKey()
        {
            return publicKey;
        }

        /// <summary>
        /// Serializes the identity key, the key type byte followed by the public key bytes.
        /// </summary>
        /// <returns>The serialized identity key.</returns>
        public byte[] serialize()
        {
            return publicKey.serialize();
        }

        /// <summary>
        /// Returns the result of <see cref="object.ToString"/> on the serialized public key. For a byte array that
        /// is the type name, not a hex fingerprint. Use the <c>fingerprint</c> classes to compare identities.
        /// </summary>
        /// <returns>The string representation of the serialized key array.</returns>
        public String getFingerprint()
        {
            return publicKey.serialize().ToString(); //Hex
        }

        /// <inheritdoc/>
        public override bool Equals(Object other)
        {
            if (other == null) return false;
            if (!(other is IdentityKey)) return false;

            return publicKey.Equals(((IdentityKey)other).getPublicKey());
        }

        /// <inheritdoc/>
        public override int GetHashCode()
        {
            return publicKey.GetHashCode();
        }
    }
}
