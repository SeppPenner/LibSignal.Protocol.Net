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

using System.Collections.Generic;

namespace libsignal.util
{
    /// <summary>
    /// Orders identity keys by their serialized public key bytes, used to sort the identity keys of a logical
    /// identity before computing its fingerprint.
    /// </summary>
    public class IdentityKeyComparator : ByteArrayComparator, IComparer<IdentityKey>
    {
        /// <inheritdoc/>
        public int Compare(IdentityKey first, IdentityKey second)
        {
            return compare(first.getPublicKey().serialize(), second.getPublicKey().serialize());
        }
    }
}
