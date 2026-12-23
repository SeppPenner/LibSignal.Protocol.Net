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

using libsignal.ecc;

namespace libsignal.state
{
    /// <summary>
    /// A class that contains a remote PreKey and collection of associated items.
    /// </summary>
    public class PreKeyBundle
    {
        private uint registrationId;

        private uint deviceId;

        private uint preKeyId;
        private ECPublicKey preKeyPublic;

        private uint signedPreKeyId;
        private ECPublicKey signedPreKeyPublic;
        private byte[] signedPreKeySignature;

        private IdentityKey identityKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="PreKeyBundle"/> class with the keys a remote client has
        /// published, which are used to build a session with that client.
        /// </summary>
        /// <param name="registrationId">The registration ID of the remote client.</param>
        /// <param name="deviceId">The device ID the pre keys belong to.</param>
        /// <param name="preKeyId">The ID of the one-time pre key.</param>
        /// <param name="preKeyPublic">The public one-time pre key, or null if the bundle has none.</param>
        /// <param name="signedPreKeyId">The ID of the signed pre key.</param>
        /// <param name="signedPreKeyPublic">The public signed pre key.</param>
        /// <param name="signedPreKeySignature">The signature over the signed pre key, made with the identity key.</param>
        /// <param name="identityKey">The identity key of the remote client.</param>
        public PreKeyBundle(uint registrationId, uint deviceId, uint preKeyId, ECPublicKey preKeyPublic,
                            uint signedPreKeyId, ECPublicKey signedPreKeyPublic, byte[] signedPreKeySignature,
                            IdentityKey identityKey)
        {
            this.registrationId = registrationId;
            this.deviceId = deviceId;
            this.preKeyId = preKeyId;
            this.preKeyPublic = preKeyPublic;
            this.signedPreKeyId = signedPreKeyId;
            this.signedPreKeyPublic = signedPreKeyPublic;
            this.signedPreKeySignature = signedPreKeySignature;
            this.identityKey = identityKey;
        }

        /// <summary>
        /// Gets the device ID of the remote client this bundle belongs to.
        /// </summary>
        /// <returns>the device ID this PreKey belongs to.</returns>
        public uint getDeviceId()
        {
            return deviceId;
        }

        /// <summary>
        /// Gets the ID of the one-time pre key in this bundle.
        /// </summary>
        /// <returns>the unique key ID for this PreKey.</returns>
        public uint getPreKeyId()
        {
            return preKeyId;
        }

        /// <summary>
        /// Gets the public one-time pre key, or null if the bundle carries none.
        /// </summary>
        /// <returns>the public key for this PreKey.</returns>
        public ECPublicKey getPreKey()
        {
            return preKeyPublic;
        }

        /// <summary>
        /// Gets the ID of the signed pre key in this bundle.
        /// </summary>
        /// <returns>the unique key ID for this signed prekey.</returns>
        public uint getSignedPreKeyId()
        {
            return signedPreKeyId;
        }

        /// <summary>
        /// Gets the public signed pre key of the remote client.
        /// </summary>
        /// <returns>the signed prekey for this PreKeyBundle.</returns>
        public ECPublicKey getSignedPreKey()
        {
            return signedPreKeyPublic;
        }

        /// <summary>
        /// Gets the signature over the serialized signed pre key, made with the identity key of the remote client.
        /// </summary>
        /// <returns>the signature over the signed prekey.</returns>
        public byte[] getSignedPreKeySignature()
        {
            return signedPreKeySignature;
        }

        /// <summary>
        /// Gets the identity key of the remote client.
        /// </summary>
        /// <returns>the <see cref="IdentityKey"/> of this PreKeys owner.</returns>
        public IdentityKey getIdentityKey()
        {
            return identityKey;
        }

        /// <summary>
        /// Gets the registration ID of the remote client.
        /// </summary>
        /// <returns>the registration ID associated with this PreKey.</returns>
        public uint getRegistrationId()
        {
            return registrationId;
        }
    }
}
