/* 
 * Copyright (C) 2017 golf1052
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
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using libsignal.util;
using System.Security.Cryptography;

namespace libsignal.devices
{
    /// <summary>
    /// A commitment to the identity keys of all devices of an account for one generation of the device list. It
    /// is the value the devices sign in a <see cref="libsignal.protocol.DeviceConsistencyMessage"/>.
    /// </summary>
    public class DeviceConsistencyCommitment
    {
        private static readonly string VERSION = "DeviceConsistencyCommitment_V0"; 

        private readonly int generation;
        private readonly byte[] serialized;

        /// <summary>
        /// Initializes a new instance of the <see cref="DeviceConsistencyCommitment"/> class. The commitment is a
        /// SHA-512 hash chain over a version string, the generation and the identity keys, sorted by their
        /// serialized form, so the order of <paramref name="identityKeys"/> does not matter.
        /// </summary>
        /// <param name="generation">The generation of the device list.</param>
        /// <param name="identityKeys">The identity keys of all devices of the account.</param>
        public DeviceConsistencyCommitment(int generation, List<IdentityKey> identityKeys)
        {
            try
            {
                List<IdentityKey> sortedIdentityKeys = new List<IdentityKey>(identityKeys);
                sortedIdentityKeys.Sort(new IdentityKeyComparator());

                SHA512 messageDigest = SHA512.Create();
                serialized = messageDigest.ComputeHash(ByteUtil.combine(new byte[][]
                    {
                        Encoding.UTF8.GetBytes(VERSION),
                        ByteUtil.intToByteArray(generation)
                    }));

                foreach (IdentityKey commitment in sortedIdentityKeys)
                {
                    serialized = messageDigest.ComputeHash(ByteUtil.combine(new byte[][]
                        {
                            serialized,
                            commitment.getPublicKey().serialize()
                        }));
                }

                this.generation = generation;
            }
            catch (Exception e)
            {
                Debug.Assert(false, e.Message);
                throw;
            }
        }

        /// <summary>
        /// Gets the commitment bytes, the SHA-512 hash computed in the constructor.
        /// </summary>
        /// <returns>The serialized commitment.</returns>
        public byte[] toByteArray()
        {
            return serialized;
        }

        /// <summary>
        /// Gets the generation of the device list this commitment belongs to.
        /// </summary>
        /// <returns>The generation.</returns>
        public int getGeneration()
        {
            return generation;
        }
    }
}
