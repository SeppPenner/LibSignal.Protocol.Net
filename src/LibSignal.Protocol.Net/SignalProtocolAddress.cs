/* 
 * Copyright (C) 2017 smndtrl, langboost, Trolldemorted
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
    /// The address of a remote party in the Signal protocol: a name (the recipient id) together with the id of
    /// one of its devices. Sessions are kept per address.
    /// </summary>
    public class SignalProtocolAddress
    {
        /// <summary>
        /// Gets the name of the remote party, for example its recipient id.
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// Gets the id of the device of the remote party.
        /// </summary>
        public uint DeviceId { get; }

        /// <summary>
        /// Initializes a new instance of the <see cref="SignalProtocolAddress"/> class.
        /// </summary>
        /// <param name="name">The name of the remote party.</param>
        /// <param name="deviceId">The id of the device of the remote party.</param>
        public SignalProtocolAddress(String name, uint deviceId)
        {
            this.Name = name;
            this.DeviceId = deviceId;
        }

        /// <inheritdoc/>
        /// <returns>The address in the form <c>name:deviceId</c>.</returns>
        public override String ToString()
        {
            return Name + ":" + DeviceId;
        }

        /// <inheritdoc/>
        public override bool Equals(Object other)
        {
            if (other == null) return false;
            if (!(other is SignalProtocolAddress)) return false;

            SignalProtocolAddress that = (SignalProtocolAddress)other;
            return this.Name.Equals(that.Name) && this.DeviceId == that.DeviceId;
        }

        /// <inheritdoc/>
        public override int GetHashCode()
        {
            return this.Name.GetHashCode() ^ (int)this.DeviceId;
        }
    }
}
