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
using System.Collections.Generic;
using System.Linq;

namespace libsignal
{
    /// <summary>
    /// The exception that is thrown when a message cannot be parsed, authenticated or decrypted, for example
    /// because it is malformed, its MAC or signature does not verify, or no session state can decrypt it.
    /// </summary>
    public class InvalidMessageException : Exception
    {

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidMessageException"/> class.
        /// </summary>
        public InvalidMessageException() { }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidMessageException"/> class with a specified error
        /// message.
        /// </summary>
        /// <param name="detailMessage">The message that describes the error.</param>
        public InvalidMessageException(String detailMessage)
                        : base(detailMessage)
        {

        }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidMessageException"/> class with the message of the
        /// exception that caused it. The causing exception itself is not kept as inner exception.
        /// </summary>
        /// <param name="exception">The exception whose message is used.</param>
        public InvalidMessageException(Exception exception)
                        : base(exception.Message)
        {

        }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidMessageException"/> class with a specified error
        /// message and a reference to the inner exception that is the cause of this exception.
        /// </summary>
        /// <param name="detailMessage">The message that describes the error.</param>
        /// <param name="exception">The exception that is the cause of the current exception.</param>
        public InvalidMessageException(String detailMessage, Exception exception)
                        : base(detailMessage, exception)
        {

        }

        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidMessageException"/> class for a message that none
        /// of several session states could decrypt. The exception message is the comma separated list of the
        /// messages of <paramref name="exceptions"/>.
        /// </summary>
        /// <param name="detailMessage">A description of the error. It is not part of the exception message.</param>
        /// <param name="exceptions">The exceptions raised by the individual decryption attempts.</param>
        public InvalidMessageException(String detailMessage, List<Exception> exceptions)
                        : base(string.Join(",", exceptions.Select(x => x.Message).ToArray()))
        {

        }
        /// <summary>
        /// Initializes a new instance of the <see cref="InvalidMessageException"/> class for a message that none
        /// of several session states could decrypt. The exception message is the comma separated list of the
        /// messages of <paramref name="exceptions"/>.
        /// </summary>
        /// <param name="detailMessage">A description of the error. It is not part of the exception message.</param>
        /// <param name="exceptions">The exceptions raised by the individual decryption attempts.</param>
        public InvalidMessageException(String detailMessage, LinkedList<Exception> exceptions)
                        : base(string.Join(",", exceptions.Select(x => x.Message).ToArray()))
        {

        }
    }
}
