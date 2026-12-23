/* 
* Copyright (C) 2017 smndtrl, langboost, golf1052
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

using System.Collections.Generic;
using libsignal;

namespace org.whispersystems.libsignal.fingerprint
{
    /// <summary>
    /// Generates the safety number (<see cref="Fingerprint"/>) of a conversation from the stable identifiers and
    /// identity keys of both parties.
    /// </summary>
    public interface FingerprintGenerator {
        /// <summary>
        /// Generates a scannable and displayable fingerprint.
        /// </summary>
        /// <param name="version">The version of the fingerprint to generate.</param>
        /// <param name="localStableIdentifier">The local client's stable identifier (for example its phone number or
        /// account identifier).</param>
        /// <param name="localIdentityKey">The local client's identity key.</param>
        /// <param name="remoteStableIdentifier">The remote party's stable identifier.</param>
        /// <param name="remoteIdentityKey">The remote party's identity key.</param>
        /// <returns>A unique fingerprint for this conversation.</returns>
        Fingerprint createFor(int version,
            byte[] localStableIdentifier,
            IdentityKey localIdentityKey,
            byte[] remoteStableIdentifier,
            IdentityKey remoteIdentityKey);

        /// <summary>
        /// Generates a scannable and displayable fingerprint for logical identities that have multiple physical
        /// identity keys (one per device). Do not trust the result unless the device consistency process has been
        /// completed for the provided local identity keys.
        /// </summary>
        /// <param name="version">The version of the fingerprint to generate.</param>
        /// <param name="localStableIdentifier">The local client's stable identifier.</param>
        /// <param name="localIdentityKey">The local client's collection of physical identity keys.</param>
        /// <param name="remoteStableIdentifier">The remote party's stable identifier.</param>
        /// <param name="remoteIdentityKey">The remote party's collection of physical identity keys.</param>
        /// <returns>A unique fingerprint for this conversation.</returns>
        Fingerprint createFor(int version,
            byte[] localStableIdentifier,
            List<IdentityKey> localIdentityKey,
            byte[] remoteStableIdentifier,
            List<IdentityKey> remoteIdentityKey);
    }
}
