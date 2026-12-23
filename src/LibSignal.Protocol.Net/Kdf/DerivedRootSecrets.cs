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

using libsignal.util;

namespace libsignal.kdf
{
    /// <summary>
    /// The secrets derived with HKDF in a Diffie-Hellman ratchet step: the next root key and a new chain key.
    /// </summary>
    public class DerivedRootSecrets
    {
        /// <summary>
        /// The number of HKDF output bytes the secrets are split from: 32 bytes root key and 32 bytes chain key.
        /// </summary>
        public static readonly int SIZE = 64;

        private readonly byte[] rootKey;
        private readonly byte[] chainKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="DerivedRootSecrets"/> class by splitting the HKDF output.
        /// </summary>
        /// <param name="okm">The <see cref="SIZE"/> bytes of HKDF output key material.</param>
        public DerivedRootSecrets(byte[] okm)
        {
            byte[][] keys = ByteUtil.split(okm, 32, 32);
            this.rootKey = keys[0];
            this.chainKey = keys[1];
        }

        /// <summary>
        /// Gets the new root key.
        /// </summary>
        /// <returns>The 32 byte root key.</returns>
        public byte[] getRootKey()
        {
            return rootKey;
        }

        /// <summary>
        /// Gets the new chain key.
        /// </summary>
        /// <returns>The 32 byte chain key.</returns>
        public byte[] getChainKey()
        {
            return chainKey;
        }
    }
}
