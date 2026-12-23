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

namespace libsignal.devices
{
    /// <summary>
    /// The VRF signature of one device over a <see cref="DeviceConsistencyCommitment"/>, together with the VRF
    /// output that verifying the signature yields.
    /// </summary>
    public class DeviceConsistencySignature
    {
        private readonly byte[] signature;
        private readonly byte[] vrfOutput;

        /// <summary>
        /// Initializes a new instance of the <see cref="DeviceConsistencySignature"/> class.
        /// </summary>
        /// <param name="signature">The VRF signature over the commitment.</param>
        /// <param name="vrfOutput">The VRF output of the verified signature.</param>
        public DeviceConsistencySignature(byte[] signature, byte[] vrfOutput)
        {
            this.signature = signature;
            this.vrfOutput = vrfOutput;
        }

        /// <summary>
        /// Gets the VRF output of the signature, the value that goes into the device consistency code.
        /// </summary>
        /// <returns>The VRF output.</returns>
        public byte[] getVrfOutput()
        {
            return vrfOutput;
        }

        /// <summary>
        /// Gets the VRF signature over the commitment.
        /// </summary>
        /// <returns>The signature.</returns>
        public byte[] getSignature()
        {
            return signature;
        }
    }
}
