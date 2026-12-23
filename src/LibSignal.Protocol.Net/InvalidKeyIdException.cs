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
    /// The exception that is thrown when no key exists for a key id, for example when a store holds no pre key,
    /// signed pre key or sender key state with the id a message refers to.
    /// </summary>
    public class InvalidKeyIdException : Exception
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidKeyIdException"/> class with a specified error
        /// message.
        /// </summary>
        /// <param name="detailMessage">The message that describes the error.</param>
        public InvalidKeyIdException(String detailMessage)
            :base(detailMessage)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidKeyIdException"/> class with the message of the
        /// exception that caused it. The causing exception itself is not kept as inner exception.
        /// </summary>
        /// <param name="exception">The exception whose message is used.</param>
        public InvalidKeyIdException(Exception exception)
            :base(exception.Message)
        {
        }
    }
}
