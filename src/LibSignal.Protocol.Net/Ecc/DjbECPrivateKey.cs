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
    /// A Curve25519 (DJB) private key.
    /// </summary>
    public class DjbECPrivateKey : ECPrivateKey
    {

        private readonly byte[] privateKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="DjbECPrivateKey"/> class.
        /// </summary>
        /// <param name="privateKey">The 32 byte Curve25519 private key.</param>
        public DjbECPrivateKey(byte[] privateKey)
        {
            this.privateKey = privateKey;
        }


        /// <inheritdoc/>
        public byte[] serialize()
        {
            return privateKey;
        }


        /// <inheritdoc/>
        public int getType()
        {
            return Curve.DJB_TYPE;
        }

        /// <summary>
        /// Gets the raw private key.
        /// </summary>
        /// <returns>The 32 byte Curve25519 private key.</returns>
        public byte[] getPrivateKey()
        {
            return privateKey;
        }
    }
}
