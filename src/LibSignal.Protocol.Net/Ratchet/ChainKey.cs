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

using libsignal.kdf;
using libsignal.util;
using System;
using System.Text;

namespace libsignal.ratchet
{
    /// <summary>
    /// A chain key of the symmetric key ratchet of a sending or receiving chain. Each step derives the next
    /// chain key with HMAC-SHA256 over the seed 0x02 and the message keys of the current step from the seed
    /// 0x01.
    /// </summary>
    public class ChainKey
    {

        private static readonly byte[] MESSAGE_KEY_SEED = { 0x01 };
        private static readonly byte[] CHAIN_KEY_SEED = { 0x02 };

        private readonly HKDF kdf;
        private readonly byte[] key;
        private readonly uint index;

        /// <summary>
        /// Initializes a new instance of the <see cref="ChainKey"/> class.
        /// </summary>
        /// <param name="kdf">The HKDF variant of the session version that derives the message keys.</param>
        /// <param name="key">The 32 byte chain key.</param>
        /// <param name="index">The position of this key in its chain, which is the counter of the message it
        /// encrypts.</param>
        public ChainKey(HKDF kdf, byte[] key, uint index)
        {
            this.kdf = kdf;
            this.key = key;
            this.index = index;
        }

        /// <summary>
        /// Gets the raw chain key.
        /// </summary>
        /// <returns>The 32 byte chain key.</returns>
        public byte[] getKey()
        {
            return key;
        }

        /// <summary>
        /// Gets the position of this key in its chain.
        /// </summary>
        /// <returns>The index, which is the counter of the message this key encrypts.</returns>
        public uint getIndex()
        {
            return index;
        }

        /// <summary>
        /// Advances the chain by one step.
        /// </summary>
        /// <returns>The next chain key, with the index incremented by one.</returns>
        public ChainKey getNextChainKey()
        {
            byte[] nextKey = getBaseMaterial(CHAIN_KEY_SEED);
            return new ChainKey(kdf, nextKey, index + 1);
        }

        /// <summary>
        /// Derives the message keys of this chain step with HKDF and the info string "WhisperMessageKeys".
        /// </summary>
        /// <returns>The cipher key, MAC key and IV for the message with this key's index.</returns>
        public MessageKeys getMessageKeys()
        {
            byte[] inputKeyMaterial = getBaseMaterial(MESSAGE_KEY_SEED);
            byte[] keyMaterialBytes = kdf.deriveSecrets(inputKeyMaterial, Encoding.UTF8.GetBytes("WhisperMessageKeys"), DerivedMessageSecrets.SIZE);
            DerivedMessageSecrets keyMaterial = new DerivedMessageSecrets(keyMaterialBytes);

            return new MessageKeys(keyMaterial.getCipherKey(), keyMaterial.getMacKey(), keyMaterial.getIv(), index);
        }

        private byte[] getBaseMaterial(byte[] seed)
        {
            try
            {
                return Sign.sha256sum(key, seed);
            }
            catch (InvalidKeyException e)
            {
                throw new Exception(e.Message);
            }
        }
    }
}
