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

namespace libsignal.exceptions
{
    /// <summary>
    /// The exception that is thrown when the identity key of a remote party is not trusted by the local
    /// <see cref="libsignal.state.IdentityKeyStore"/>, for example because it changed since it was first seen.
    /// </summary>
    public class UntrustedIdentityException : Exception
    {
        private readonly String name;
        private readonly IdentityKey key;

        /// <summary>
        /// Initializes a new instance of the <see cref="UntrustedIdentityException"/> class.
        /// </summary>
        /// <param name="name">The name of the remote party whose identity is not trusted.</param>
        /// <param name="key">The untrusted identity key of the remote party.</param>
        public UntrustedIdentityException(String name, IdentityKey key)
        {
            this.name = name;
            this.key = key;
        }

        /// <summary>
        /// Gets the identity key that was not trusted.
        /// </summary>
        /// <returns>The untrusted identity key.</returns>
        public IdentityKey getUntrustedIdentity()
        {
            return key;
        }

        /// <summary>
        /// Gets the name of the remote party whose identity key was not trusted.
        /// </summary>
        /// <returns>The name of the remote party.</returns>
        public String getName()
        {
            return name;
        }
    }
}