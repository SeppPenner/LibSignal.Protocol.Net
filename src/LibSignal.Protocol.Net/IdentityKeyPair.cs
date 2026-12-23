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

using Google.Protobuf;
using libsignal.ecc;
using libsignal.state;

namespace libsignal
{
    /// <summary>
    /// Holder for public and private identity key pair.
    /// </summary>
    public class IdentityKeyPair
    {
        private readonly IdentityKey publicKey;
        private readonly ECPrivateKey privateKey;

        /// <summary>
        /// Initializes a new instance of the <see cref="IdentityKeyPair"/> class.
        /// </summary>
        /// <param name="publicKey">The public identity key.</param>
        /// <param name="privateKey">The private key that belongs to <paramref name="publicKey"/>.</param>
        public IdentityKeyPair(IdentityKey publicKey, ECPrivateKey privateKey)
        {
            this.publicKey = publicKey;
            this.privateKey = privateKey;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="IdentityKeyPair"/> class from its serialized form, an
        /// <c>IdentityKeyPairStructure</c> protobuf message as written by <see cref="serialize"/>.
        /// </summary>
        /// <param name="serialized">The serialized identity key pair.</param>
        /// <exception cref="InvalidKeyException">Thrown when the data cannot be parsed or the public key cannot be
        /// decoded.</exception>
        public IdentityKeyPair(byte[] serialized)
        {
            try
            {
                IdentityKeyPairStructure structure = IdentityKeyPairStructure.Parser.ParseFrom(serialized);
                this.publicKey = new IdentityKey(structure.PublicKey.ToByteArray(), 0);
                this.privateKey = Curve.decodePrivatePoint(structure.PrivateKey.ToByteArray());
            }
            catch (InvalidProtocolBufferException e)
            {
                throw new InvalidKeyException(e);
            }
        }

        /// <summary>
        /// Gets the public identity key.
        /// </summary>
        /// <returns>The public identity key.</returns>
        public IdentityKey getPublicKey()
        {
            return publicKey;
        }

        /// <summary>
        /// Gets the private key of the identity key pair.
        /// </summary>
        /// <returns>The private key.</returns>
        public ECPrivateKey getPrivateKey()
        {
            return privateKey;
        }

        /// <summary>
        /// Serializes the identity key pair as an <c>IdentityKeyPairStructure</c> protobuf message.
        /// </summary>
        /// <returns>The serialized identity key pair.</returns>
        public byte[] serialize()
        {
            return new IdentityKeyPairStructure
            {
                PublicKey = ByteString.CopyFrom(publicKey.serialize()),
                PrivateKey = ByteString.CopyFrom(privateKey.serialize())

            }.ToByteArray();
        }
    }
}
