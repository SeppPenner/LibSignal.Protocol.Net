/* 
 * Copyright (C) 2017 golf1052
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

using System.Diagnostics;
using libsignal.devices;
using libsignal.ecc;
using org.whispersystems.curve25519;
using Google.Protobuf;

namespace libsignal.protocol
{
    /// <summary>
    /// The message in which a device publishes its VRF signature over a <see cref="DeviceConsistencyCommitment"/>,
    /// so that the other devices of the account can compute the device consistency code. It is serialized as a
    /// <c>DeviceConsistencyCodeMessage</c> protobuf message with the generation and the signature.
    /// </summary>
    public class DeviceConsistencyMessage
    {
        private readonly DeviceConsistencySignature signature;
        private readonly int generation;
        private readonly byte[] serialized;

        /// <summary>
        /// Initializes a new instance of the <see cref="DeviceConsistencyMessage"/> class for the local device by
        /// signing the commitment with the private identity key (VRF signature) and serializing the result.
        /// </summary>
        /// <param name="commitment">The commitment to the identity keys of the devices.</param>
        /// <param name="identityKeyPair">The identity key pair of the local device.</param>
        /// <exception cref="InvalidKeyException">Thrown when the identity key pair cannot be used for the VRF
        /// signature.</exception>
        /// <exception cref="VrfSignatureVerificationFailedException">Thrown when the freshly computed signature does
        /// not verify.</exception>
        public DeviceConsistencyMessage(DeviceConsistencyCommitment commitment, IdentityKeyPair identityKeyPair)
        {
            try
            {
                byte[] signatureBytes = Curve.calculateVrfSignature(identityKeyPair.getPrivateKey(), commitment.toByteArray());
                byte[] vrfOutputBytes = Curve.verifyVrfSignature(identityKeyPair.getPublicKey().getPublicKey(), commitment.toByteArray(), signatureBytes);

                this.generation = commitment.getGeneration();
                this.signature = new DeviceConsistencySignature(signatureBytes, vrfOutputBytes);
                this.serialized = new DeviceConsistencyCodeMessage
                {
                    Generation = (uint) commitment.getGeneration(),
                    Signature = ByteString.CopyFrom(signature.getSignature())
                }.ToByteArray();
            }
            catch (InvalidKeyException)
            {
                Debug.Assert(false);
                throw;
            }
            catch (VrfSignatureVerificationFailedException)
            {
                Debug.Assert(false);
                throw;
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="DeviceConsistencyMessage"/> class by parsing the message of
        /// another device and verifying its VRF signature over the commitment.
        /// </summary>
        /// <param name="commitment">The commitment to the identity keys of the devices.</param>
        /// <param name="serialized">The serialized message as received.</param>
        /// <param name="identityKey">The identity key of the device that sent the message.</param>
        /// <exception cref="InvalidMessageException">Thrown when the message cannot be parsed or the signature does
        /// not verify.</exception>
        public DeviceConsistencyMessage(DeviceConsistencyCommitment commitment, byte[] serialized, IdentityKey identityKey)
        {
            try
            {
                DeviceConsistencyCodeMessage message = DeviceConsistencyCodeMessage.Parser.ParseFrom(serialized);
                byte[] vrfOutputBytes = Curve.verifyVrfSignature(identityKey.getPublicKey(), commitment.toByteArray(), message.Signature.ToByteArray());

                this.generation = (int)message.Generation;
                this.signature = new DeviceConsistencySignature(message.Signature.ToByteArray(), vrfOutputBytes);
                this.serialized = serialized;
            }
            catch (InvalidProtocolBufferException e)
            {
                throw new InvalidMessageException(e);
            }
            catch (InvalidKeyException e)
            {
                throw new InvalidMessageException(e);
            }
            catch (VrfSignatureVerificationFailedException e)
            {
                throw new InvalidMessageException(e);
            }
        }

        /// <summary>
        /// Gets the serialized message.
        /// </summary>
        /// <returns>The serialized <c>DeviceConsistencyCodeMessage</c>.</returns>
        public byte[] getSerialized()
        {
            return serialized;
        }

        /// <summary>
        /// Gets the VRF signature of the device together with its VRF output.
        /// </summary>
        /// <returns>The device consistency signature.</returns>
        public DeviceConsistencySignature getSignature()
        {
            return signature;
        }

        /// <summary>
        /// Gets the generation of the device list the signature belongs to.
        /// </summary>
        /// <returns>The generation.</returns>
        public int getGeneration()
        {
            return generation;
        }
    }
}
