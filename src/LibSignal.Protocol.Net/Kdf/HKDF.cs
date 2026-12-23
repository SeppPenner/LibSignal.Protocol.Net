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
using System;
using System.IO;

namespace libsignal.kdf
{
    /// <summary>
    /// The HMAC-based key derivation function (HKDF, RFC 5869) with HMAC-SHA256 that derives the ratchet and
    /// message keys. The versions differ only in the counter of the first expand iteration, see
    /// <see cref="getIterationStartOffset"/>.
    /// </summary>
    public abstract class HKDF
    {

        private static readonly int HASH_OUTPUT_SIZE = 32;

        /// <summary>
        /// Creates the HKDF variant for a message version: <see cref="HKDFv2"/> for version 2 and
        /// <see cref="HKDFv3"/> for version 3.
        /// </summary>
        /// <param name="messageVersion">The session or message version.</param>
        /// <returns>The HKDF variant for the version.</returns>
        /// <exception cref="Exception">Thrown when the version is neither 2 nor 3.</exception>
        public static HKDF createFor(uint messageVersion)
        {
            switch (messageVersion)
            {
                // HKDFv2 is obsolete for new work, but message version 2 sessions still derive their keys with it.
#pragma warning disable CS0618
                case 2: return new HKDFv2();
#pragma warning restore CS0618
                case 3: return new HKDFv3();
                default: throw new Exception("Unknown version: " + messageVersion);
            }
        }

        /// <summary>
        /// Derives key material with an all zero salt of the hash length (32 bytes).
        /// </summary>
        /// <param name="inputKeyMaterial">The input key material, for example a Diffie-Hellman shared secret.</param>
        /// <param name="info">The context and application specific info string, may be <c>null</c>.</param>
        /// <param name="outputLength">The number of bytes to derive.</param>
        /// <returns>The derived output key material.</returns>
        public byte[] deriveSecrets(byte[] inputKeyMaterial, byte[] info, int outputLength)
        {
            byte[] salt = new byte[HASH_OUTPUT_SIZE];
            return deriveSecrets(inputKeyMaterial, salt, info, outputLength);
        }

        /// <summary>
        /// Derives key material: the HKDF extract step with the salt, followed by the expand step with the info
        /// string.
        /// </summary>
        /// <param name="inputKeyMaterial">The input key material, for example a Diffie-Hellman shared secret.</param>
        /// <param name="salt">The salt of the extract step, the ratchet uses the current root key.</param>
        /// <param name="info">The context and application specific info string, may be <c>null</c>.</param>
        /// <param name="outputLength">The number of bytes to derive.</param>
        /// <returns>The derived output key material.</returns>
        public byte[] deriveSecrets(byte[] inputKeyMaterial, byte[] salt, byte[] info, int outputLength)
        {
            byte[] prk = extract(salt, inputKeyMaterial);
            return expand(prk, info, outputLength);
        }

        private byte[] extract(byte[] salt, byte[] inputKeyMaterial)
        {
            try
            {
                return Sign.sha256sum(salt, inputKeyMaterial);
            }
            catch (Exception e)
            {
                throw new Exception(e.Message);
            }
        }

        private byte[] expand(byte[] prk, byte[] info, int outputSize)
        {
            try
            {
                int iterations = (int)Math.Ceiling((double)outputSize / (double)HASH_OUTPUT_SIZE);
                byte[] mixin = new byte[0];
                MemoryStream results = new MemoryStream();
                int remainingBytes = outputSize;

                for (int i = getIterationStartOffset(); i < iterations + getIterationStartOffset(); i++)
                {
                    MemoryStream msg = new MemoryStream();
                    msg.Write(mixin, 0, mixin.Length);
                    if (info != null)
                    {
                        msg.Write(info, 0, info.Length);
                    }
                    byte[] ib = BitConverter.GetBytes(i);
                    msg.Write(ib, 0, 1);

                    byte[] stepResult = Sign.sha256sum(prk, msg.ToArray());
                    int stepSize = Math.Min(remainingBytes, stepResult.Length);

                    results.Write(stepResult, 0, stepSize);

                    mixin = stepResult;
                    remainingBytes -= stepSize;
                }

                return results.ToArray();
            }
            catch (Exception e)
            {
                throw new Exception(e.Message);
            }
        }

        /// <summary>
        /// Gets the counter value of the first expand iteration. RFC 5869 starts at 1 (version 3), the legacy
        /// version 2 derivation starts at 0.
        /// </summary>
        /// <returns>The counter value of the first expand iteration.</returns>
        protected abstract int getIterationStartOffset();

    }
}
