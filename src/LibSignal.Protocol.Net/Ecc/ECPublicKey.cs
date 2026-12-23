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

namespace libsignal.ecc
{
    /// <summary>
    /// An elliptic curve public key. Public keys are comparable, the ordering decides the Alice and Bob roles
    /// of a symmetric session setup.
    /// </summary>
    public interface ECPublicKey : IComparable
    {

        //int KEY_SIZE = 33;

        /// <summary>
        /// Serializes the public key as a key type byte followed by the key.
        /// </summary>
        /// <returns>The serialized public key, 33 bytes for a Curve25519 key.</returns>
        byte[] serialize();

        /// <summary>
        /// Gets the key type, <see cref="Curve.DJB_TYPE"/> for a Curve25519 key.
        /// </summary>
        /// <returns>The key type.</returns>
        int getType();
    }
}
