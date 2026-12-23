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
    /// The exception that is thrown when a message was formatted by a protocol version that is no longer
    /// supported.
    /// </summary>
    public class LegacyMessageException : Exception
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="LegacyMessageException"/> class.
        /// </summary>
        public LegacyMessageException()
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="LegacyMessageException"/> class with a specified error
        /// message.
        /// </summary>
        /// <param name="s">The message that describes the error.</param>
        public LegacyMessageException(String s)
            : base(s)
        {
        }
    }
}
