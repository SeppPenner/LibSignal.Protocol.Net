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
using Google.Protobuf;
using libsignal.ecc;

namespace libsignal.state
{
    /// <summary>
    /// A locally stored signed pre key: its ID, creation timestamp, key pair and the signature made over its public
    /// key with the identity key, as kept in a <see cref="SignedPreKeyStore"/>.
    /// </summary>
    public class SignedPreKeyRecord
    {
        private SignedPreKeyRecordStructure structure;

        /// <summary>
        /// Initializes a new instance of the <see cref="SignedPreKeyRecord"/> class for a newly generated signed pre
        /// key.
        /// </summary>
        /// <param name="id">The ID of the signed pre key.</param>
        /// <param name="timestamp">The time the signed pre key was generated, in milliseconds. The value is only
        /// stored, the library does not interpret it.</param>
        /// <param name="keyPair">The key pair of the signed pre key.</param>
        /// <param name="signature">The signature over the serialized public key, made with the identity key.</param>
        public SignedPreKeyRecord(uint id, ulong timestamp, ECKeyPair keyPair, byte[] signature)
        {
            this.structure = new SignedPreKeyRecordStructure
            {
                Id = id,
                PublicKey = ByteString.CopyFrom(keyPair.getPublicKey().serialize()),
                PrivateKey = ByteString.CopyFrom(keyPair.getPrivateKey().serialize()),
                Signature = ByteString.CopyFrom(signature),
                Timestamp = timestamp
            };
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SignedPreKeyRecord"/> class from its serialized form.
        /// </summary>
        /// <param name="serialized">A record serialized with <see cref="serialize"/>.</param>
        /// <exception cref="Google.Protobuf.InvalidProtocolBufferException">when the data is not a valid serialized
        /// record.</exception>
        public SignedPreKeyRecord(byte[] serialized)
        {
            this.structure = SignedPreKeyRecordStructure.Parser.ParseFrom(serialized);
        }

        /// <summary>
        /// Gets the ID of the signed pre key.
        /// </summary>
        /// <returns>The signed pre key ID.</returns>
        public uint getId()
        {
            return this.structure.Id;
        }

        /// <summary>
        /// Gets the time the signed pre key was generated.
        /// </summary>
        /// <returns>The creation timestamp in milliseconds, as it was passed to the constructor.</returns>
        public ulong getTimestamp()
        {
            return this.structure.Timestamp;
        }

        /// <summary>
        /// Gets the key pair of the signed pre key, decoded from the stored public and private key bytes.
        /// </summary>
        /// <returns>The signed pre key pair.</returns>
        public ECKeyPair getKeyPair()
        {
            try
            {
                ECPublicKey publicKey = Curve.decodePoint(this.structure.PublicKey.ToByteArray(), 0);
                ECPrivateKey privateKey = Curve.decodePrivatePoint(this.structure.PrivateKey.ToByteArray());

                return new ECKeyPair(publicKey, privateKey);
            }
            catch (InvalidKeyException e)
            {
                throw new Exception(e.Message);
            }
        }

        /// <summary>
        /// Gets the signature over the serialized public signed pre key, made with the identity key.
        /// </summary>
        /// <returns>The signature bytes.</returns>
        public byte[] getSignature()
        {
            return this.structure.Signature.ToByteArray();
        }

        /// <summary>
        /// Serializes the record into its protobuf representation for durable storage.
        /// </summary>
        /// <returns>The serialized record.</returns>
        public byte[] serialize()
        {
            return this.structure.ToByteArray();
        }
    }
}
