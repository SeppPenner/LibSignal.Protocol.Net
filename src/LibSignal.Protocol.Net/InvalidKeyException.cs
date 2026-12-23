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
    /// The exception that is thrown when a key cannot be decoded or used, for example because it has an unknown
    /// key type, a wrong length or a signature on it does not verify.
    /// </summary>
    public class InvalidKeyException : Exception
    {

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidKeyException"/> class.
        /// </summary>
        public InvalidKeyException() { }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidKeyException"/> class with a specified error message.
        /// </summary>
        /// <param name="detailMessage">The message that describes the error.</param>
        public InvalidKeyException(String detailMessage)
            : base(detailMessage)
        {

        }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidKeyException"/> class with the message of the
        /// exception that caused it. The causing exception itself is not kept as inner exception.
        /// </summary>
        /// <param name="exception">The exception whose message is used.</param>
        public InvalidKeyException(Exception exception)
            : base(exception.Message)
        {

        }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidKeyException"/> class with a specified error message
        /// and a reference to the inner exception that is the cause of this exception.
        /// </summary>
        /// <param name="detailMessage">The message that describes the error.</param>
        /// <param name="exception">The exception that is the cause of the current exception.</param>
        public InvalidKeyException(String detailMessage, Exception exception)
            : base(detailMessage, exception)
        {

        }
    }
}
