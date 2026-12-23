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

namespace libsignal
{
    /// <summary>
    /// The exception that is thrown when a message carries a protocol version that this implementation does not
    /// know.
    /// </summary>
    public class InvalidVersionException : Exception
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidVersionException"/> class.
        /// </summary>
        public InvalidVersionException()
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidVersionException"/> class with a specified error
        /// message.
        /// </summary>
        /// <param name="detailMessage">The message that describes the error.</param>
        public InvalidVersionException(String detailMessage)
            : base (detailMessage)
        {
        }
    }
}
