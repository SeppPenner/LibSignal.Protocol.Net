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

namespace libsignal.util
{
    /// <summary>
    /// An immutable pair of two values, ported from the Java helper of the same name.
    /// </summary>
    /// <typeparam name="T1">The type of the first value.</typeparam>
    /// <typeparam name="T2">The type of the second value.</typeparam>
    public class Pair<T1, T2>
    {
        private readonly T1 v1;
        private readonly T2 v2;

        /// <summary>
        /// Initializes a new instance of the <see cref="Pair{T1, T2}"/> class.
        /// </summary>
        /// <param name="v1">The first value.</param>
        /// <param name="v2">The second value.</param>
        public Pair(T1 v1, T2 v2)
        {
            this.v1 = v1;
            this.v2 = v2;
        }

        /// <summary>
        /// Gets the first value.
        /// </summary>
        /// <returns>The first value.</returns>
        public T1 first()
        {
            return v1;
        }

        /// <summary>
        /// Gets the second value.
        /// </summary>
        /// <returns>The second value.</returns>
        public T2 second()
        {
            return v2;
        }

        /// <summary>
        /// Determines whether the given object is a pair with equal values. This is the Java style method, it does
        /// not override <see cref="object.Equals(object)"/>.
        /// </summary>
        /// <param name="o">The object to compare with.</param>
        /// <returns><c>true</c> if <paramref name="o"/> is a pair of the same type whose values are equal (or both
        /// <c>null</c>), otherwise <c>false</c>.</returns>
        public bool equals(Object o)
        {
            return o is Pair<T1, T2> &&
                equal(((Pair<T1, T2>)o).first(), first()) &&
                equal(((Pair<T1, T2>)o).second(), second());
        }

        /// <summary>
        /// Computes a hash code from the hash codes of both values. This is the Java style method, it does not
        /// override <see cref="object.GetHashCode"/>, and both values must be non-null.
        /// </summary>
        /// <returns>The XOR of the hash codes of both values.</returns>
        public int hashCode()
        {
            return first().GetHashCode() ^ second().GetHashCode();
        }

        private bool equal(Object first, Object second)
        {
            if (first == null && second == null) return true;
            if (first == null || second == null) return false;
            return first.Equals(second);
        }
    }
}
