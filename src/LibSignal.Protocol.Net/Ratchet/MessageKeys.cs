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

namespace libsignal.ratchet
{
    /// <summary>
    /// The keys that encrypt and authenticate a single message, derived from a <see cref="ChainKey"/>.
    /// </summary>
    public class MessageKeys
    {

        private readonly byte[] cipherKey;
        private readonly byte[] macKey;
        private readonly byte[] iv;
        private readonly uint counter;

        /// <summary>
        /// Initializes a new instance of the <see cref="MessageKeys"/> class.
        /// </summary>
        /// <param name="cipherKey">The 32 byte AES-256 key that encrypts the message.</param>
        /// <param name="macKey">The 32 byte HMAC-SHA256 key that authenticates the message.</param>
        /// <param name="iv">The 16 byte AES-CBC IV.</param>
        /// <param name="counter">The counter of the message these keys belong to.</param>
        public MessageKeys(byte[] cipherKey, byte[] macKey, byte[] iv, uint counter)
        {
            this.cipherKey = cipherKey;
            this.macKey = macKey;
            this.iv = iv;
            this.counter = counter;
        }

        /// <summary>
        /// Gets the key that encrypts the message.
        /// </summary>
        /// <returns>The 32 byte AES-256 key.</returns>
        public byte[] getCipherKey()
        {
            return cipherKey;
        }

        /// <summary>
        /// Gets the key that authenticates the message.
        /// </summary>
        /// <returns>The 32 byte HMAC-SHA256 key.</returns>
        public byte[] getMacKey()
        {
            return macKey;
        }

        /// <summary>
        /// Gets the initialization vector for the message encryption.
        /// </summary>
        /// <returns>The 16 byte AES-CBC IV.</returns>
        public byte[] getIv()
        {
            return iv;
        }

        /// <summary>
        /// Gets the counter of the message these keys belong to.
        /// </summary>
        /// <returns>The message counter, the index of the chain key the keys were derived from.</returns>
        public uint getCounter()
        {
            return counter;
        }
    }
}
