/* 
 * Copyright (C) 2017 smndtrl, langboost, golf1052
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


using Google.Protobuf;
using libsignal.fingerprint;
using libsignal.util;

namespace org.whispersystems.libsignal.fingerprint
{
    /// <summary>
    /// The scannable form of a safety number: a serialized <see cref="CombinedFingerprints"/> protobuf with the
    /// version and the first 32 bytes of the local and the remote fingerprint, meant to be shown as a QR code.
    /// </summary>
    public class ScannableFingerprint
    {
        private readonly int version;
        private readonly CombinedFingerprints fingerprints;

        internal ScannableFingerprint(int version, byte[] localFingerprintData, byte[] remoteFingerprintData)
        {
            LogicalFingerprint localFingerprint = new LogicalFingerprint
            {
                Content = ByteString.CopyFrom(ByteUtil.trim(localFingerprintData, 32))
            };

            LogicalFingerprint remoteFingerprint = new LogicalFingerprint
            {
                Content = ByteString.CopyFrom(ByteUtil.trim(remoteFingerprintData, 32))
            };

            this.version = version;
            this.fingerprints = new CombinedFingerprints
            {
                Version = (uint)version,
                LocalFingerprint = localFingerprint,
                RemoteFingerprint = remoteFingerprint
            };
        }

        /// <summary>
        /// Gets the serialized fingerprint data.
        /// </summary>
        /// <returns>A byte string to be displayed in a QR code.</returns>
        public byte[] getSerialized()
        {
            return fingerprints.ToByteArray();
        }

        /// <summary>
        /// Compare a scanned QR code with what we expect.
        /// </summary>
        /// <param name="scannedFingerprintData">The scanned data</param>
        /// <returns>True if matching, otherwise false.</returns>
        /// <exception cref="FingerprintVersionMismatchException">if the scanned fingerprint is the wrong version.</exception>
        /// <exception cref="FingerprintParsingException">if the scanned data is not a valid serialized fingerprint.</exception>
        public bool compareTo(byte[] scannedFingerprintData)
        {
            try
            {
                CombinedFingerprints scanned = CombinedFingerprints.Parser.ParseFrom(scannedFingerprintData);

                if (scanned.RemoteFingerprintOneofCase == CombinedFingerprints.RemoteFingerprintOneofOneofCase.None ||
                    scanned.LocalFingerprintOneofCase == CombinedFingerprints.LocalFingerprintOneofOneofCase.None ||
                    scanned.VersionOneofCase == CombinedFingerprints.VersionOneofOneofCase.None ||
                    scanned.Version != version)
                {
                    throw new FingerprintVersionMismatchException((int)scanned.Version, version);
                }

                return ByteUtil.isEqual(fingerprints.LocalFingerprint.Content.ToByteArray(), scanned.RemoteFingerprint.Content.ToByteArray()) &&
                       ByteUtil.isEqual(fingerprints.RemoteFingerprint.Content.ToByteArray(), scanned.LocalFingerprint.Content.ToByteArray());
            }
            catch (InvalidProtocolBufferException e)
            {
                throw new FingerprintParsingException(e);
            }
        }
    }
}
