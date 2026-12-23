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

namespace org.whispersystems.libsignal.fingerprint
{
    /// <summary>
    /// The exception that signals that a scanned fingerprint belongs to different stable identifiers than the
    /// ones of the conversation it was compared against.
    /// </summary>
    public class FingerprintIdentifierMismatchException : Exception
    {
        private readonly string localIdentifier;
        private readonly string remoteIdentifier;
        private readonly string scannedLocalIdentifier;
        private readonly string scannedRemoteIdentifier;

        /// <summary>
        /// Initializes a new instance of the <see cref="FingerprintIdentifierMismatchException"/> class.
        /// </summary>
        /// <param name="localIdentifier">The expected local stable identifier.</param>
        /// <param name="remoteIdentifier">The expected remote stable identifier.</param>
        /// <param name="scannedLocalIdentifier">The local stable identifier found in the scanned fingerprint.</param>
        /// <param name="scannedRemoteIdentifier">The remote stable identifier found in the scanned fingerprint.</param>
        public FingerprintIdentifierMismatchException(string localIdentifier, string remoteIdentifier,
            string scannedLocalIdentifier, string scannedRemoteIdentifier)
        {
            this.localIdentifier = localIdentifier;
            this.remoteIdentifier = remoteIdentifier;
            this.scannedLocalIdentifier = scannedLocalIdentifier;
            this.scannedRemoteIdentifier = scannedRemoteIdentifier;
        }

        /// <summary>
        /// Gets the remote stable identifier found in the scanned fingerprint.
        /// </summary>
        /// <returns>The scanned remote identifier.</returns>
        public string getScannedRemoteIdentifier()
        {
            return scannedRemoteIdentifier;
        }

        /// <summary>
        /// Gets the local stable identifier found in the scanned fingerprint.
        /// </summary>
        /// <returns>The scanned local identifier.</returns>
        public string getScannedLocalIdentifier()
        {
            return scannedLocalIdentifier;
        }

        /// <summary>
        /// Gets the expected remote stable identifier.
        /// </summary>
        /// <returns>The expected remote identifier.</returns>
        public string getRemoteIdentifier()
        {
            return remoteIdentifier;
        }

        /// <summary>
        /// Gets the expected local stable identifier.
        /// </summary>
        /// <returns>The expected local identifier.</returns>
        public string getLocalIdentifier()
        {
            return localIdentifier;
        }
    }
}
