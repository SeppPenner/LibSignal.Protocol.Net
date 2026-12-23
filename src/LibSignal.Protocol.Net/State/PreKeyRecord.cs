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
    /// A locally stored one-time pre key: its ID and its key pair, as kept in a <see cref="PreKeyStore"/>.
    /// </summary>
    public class PreKeyRecord
    {
        private PreKeyRecordStructure structure;

        /// <summary>
        /// Initializes a new instance of the <see cref="PreKeyRecord"/> class for a newly generated one-time pre key.
        /// </summary>
        /// <param name="id">The ID of the pre key.</param>
        /// <param name="keyPair">The key pair of the pre key.</param>
        public PreKeyRecord(uint id, ECKeyPair keyPair)
        {
            this.structure = new PreKeyRecordStructure
            {
                Id = id,
                PublicKey = ByteString.CopyFrom(keyPair.getPublicKey().serialize()),
                PrivateKey = ByteString.CopyFrom(keyPair.getPrivateKey().serialize())
            };
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PreKeyRecord"/> class from its serialized form.
        /// </summary>
        /// <param name="serialized">A record serialized with <see cref="serialize"/>.</param>
        /// <exception cref="Google.Protobuf.InvalidProtocolBufferException">when the data is not a valid serialized
        /// record.</exception>
        public PreKeyRecord(byte[] serialized)
        {
            this.structure = PreKeyRecordStructure.Parser.ParseFrom(serialized);
        }

        /// <summary>
        /// Gets the ID of the pre key.
        /// </summary>
        /// <returns>The pre key ID.</returns>
        public uint getId()
        {
            return this.structure.Id;
        }

        /// <summary>
        /// Gets the key pair of the pre key, decoded from the stored public and private key bytes.
        /// </summary>
        /// <returns>The pre key pair.</returns>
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
        /// Serializes the record into its protobuf representation for durable storage.
        /// </summary>
        /// <returns>The serialized record.</returns>
        public byte[] serialize()
        {
            return this.structure.ToByteArray();
        }
    }
}
