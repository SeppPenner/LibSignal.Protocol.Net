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

namespace libsignal.protocol
{
    /// <summary>
    /// The base class of all messages the Signal protocol puts on the wire: <see cref="SignalMessage"/>,
    /// <see cref="PreKeySignalMessage"/>, <see cref="SenderKeyMessage"/> and
    /// <see cref="SenderKeyDistributionMessage"/>.
    /// </summary>
    public abstract class CiphertextMessage
    {

        /// <summary>
        /// The current message version. The first byte of a serialized message carries the message version in
        /// its high four bits and this version in its low four bits.
        /// </summary>
        public const uint CURRENT_VERSION = 3;

        /// <summary>
        /// The message type of a <see cref="SignalMessage"/>, a regular Double Ratchet message in an established
        /// session.
        /// </summary>
        public const uint WHISPER_TYPE = 2;

        /// <summary>
        /// The message type of a <see cref="PreKeySignalMessage"/>, a message that also carries the information
        /// the recipient needs to build the session from its pre keys.
        /// </summary>
        public const uint PREKEY_TYPE = 3;

        /// <summary>
        /// The message type of a <see cref="SenderKeyMessage"/>, a group message encrypted with a sender key.
        /// </summary>
        public const uint SENDERKEY_TYPE = 4;

        /// <summary>
        /// The message type of a <see cref="SenderKeyDistributionMessage"/>, which distributes a sender key to the
        /// members of a group.
        /// </summary>
        public const uint SENDERKEY_DISTRIBUTION_TYPE = 5;

        /// <summary>
        /// This should be the worst case (worse than V2).  So not always accurate, but good enough for padding.
        /// </summary>
        public const uint ENCRYPTED_MESSAGE_OVERHEAD = 53;

        /// <summary>
        /// Serializes the message into the bytes that are sent on the wire.
        /// </summary>
        /// <returns>The serialized message.</returns>
        public abstract byte[] serialize();
        /// <summary>
        /// Gets the message type, one of <see cref="WHISPER_TYPE"/>, <see cref="PREKEY_TYPE"/>,
        /// <see cref="SENDERKEY_TYPE"/> or <see cref="SENDERKEY_DISTRIBUTION_TYPE"/>.
        /// </summary>
        /// <returns>The message type.</returns>
        public abstract uint getType();

    }
}
