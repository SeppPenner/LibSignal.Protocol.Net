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

namespace libsignal.groups
{
    /// <summary>
    /// A representation of a (groupId + senderId + deviceId) tuple.
    /// </summary>
    public class SenderKeyName
    {
        private readonly String groupId;
        private readonly SignalProtocolAddress sender;

        /// <summary>
        /// Initializes a new instance of the <see cref="SenderKeyName"/> class.
        /// </summary>
        /// <param name="groupId">The identifier of the group.</param>
        /// <param name="sender">The address (name and device id) of the sender within the group.</param>
        public SenderKeyName(String groupId, SignalProtocolAddress sender)
        {
            this.groupId = groupId;
            this.sender = sender;
        }

        /// <summary>
        /// Gets the identifier of the group.
        /// </summary>
        /// <returns>The group id.</returns>
        public String getGroupId()
        {
            return groupId;
        }

        /// <summary>
        /// Gets the address of the sender within the group.
        /// </summary>
        /// <returns>The sender's name and device id.</returns>
        public SignalProtocolAddress getSender()
        {
            return sender;
        }

        /// <summary>
        /// Serializes this name into a string of the form <c>groupId::senderName::deviceId</c>.
        /// </summary>
        /// <returns>The serialized sender key name.</returns>
        public String serialize()
        {
            return groupId + "::" + sender.Name + "::" + sender.DeviceId;
        }

        /// <inheritdoc/>
        public override bool Equals(Object other)
        {
            if (other == null) return false;
            if (!(other is SenderKeyName)) return false;

            SenderKeyName that = (SenderKeyName)other;

            return
                this.groupId.Equals(that.groupId) &&
                this.sender.Equals(that.sender);
        }

        /// <inheritdoc/>
        public override int GetHashCode()
        {
            return this.groupId.GetHashCode() ^ this.sender.GetHashCode();
        }
    }
}
