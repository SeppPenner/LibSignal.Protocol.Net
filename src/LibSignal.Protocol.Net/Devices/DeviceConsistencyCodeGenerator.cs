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
using libsignal.util;
using System.Security.Cryptography;

namespace libsignal.devices
{
    /// <summary>
    /// Generates the device consistency code, a short numeric code that all devices of an account display. The
    /// devices agree on their list of identity keys if and only if they show the same code.
    /// </summary>
    public class DeviceConsistencyCodeGenerator
    {
        /// <summary>
        /// The version of the code format, the first input of the hash the code is derived from.
        /// </summary>
        public const int CODE_VERSION = 0;
        
        /// <summary>
        /// Generates the device consistency code for a commitment and the signatures the devices made over it. The
        /// code is derived with SHA-512 from <see cref="CODE_VERSION"/>, the commitment and the VRF outputs of the
        /// signatures, sorted by signature bytes, so the order of <paramref name="signatures"/> does not matter.
        /// </summary>
        /// <param name="commitment">The commitment to the identity keys of the devices.</param>
        /// <param name="signatures">The VRF signatures of the devices over the commitment.</param>
        /// <returns>A six digit numeric code.</returns>
        public static string generateFor(DeviceConsistencyCommitment commitment, List<DeviceConsistencySignature> signatures)
        {
            try
            {
                List<DeviceConsistencySignature> sortedSignatures = new List<DeviceConsistencySignature>(signatures);
                sortedSignatures.Sort(new SignatureComparator());

                SHA512 messageDigest = SHA512.Create();
                byte[] hash = messageDigest.ComputeHash(ByteUtil.combine(new byte[][]
                {
                    ByteUtil.shortToByteArray(CODE_VERSION),
                    commitment.toByteArray()
                }));

                foreach (DeviceConsistencySignature signature in sortedSignatures)
                {
                    hash = messageDigest.ComputeHash(ByteUtil.combine(new byte[][]
                        {
                            hash,
                            signature.getVrfOutput()
                        }));
                }

                string digits = getEncodedChunk(hash, 0) + getEncodedChunk(hash, 5);
                return digits.Substring(0, 6);
            }
            catch (Exception e)
            {
                Debug.Assert(false, e.Message);
                throw;
            }
        }

        private static string getEncodedChunk(byte[] hash, int offset)
        {
            long chunk = ByteUtil.byteArray5ToLong(hash, offset) % 100000;
            return string.Format("{0:d5}", chunk);
        }
    }

    class SignatureComparator : ByteArrayComparator, IComparer<DeviceConsistencySignature>
    {
        public int Compare(DeviceConsistencySignature first, DeviceConsistencySignature second)
        {
            return compare(first.getSignature(), second.getSignature());
        }
    }
}
