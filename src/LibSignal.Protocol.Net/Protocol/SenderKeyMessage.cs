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
using libsignal.util;

namespace libsignal.protocol
{
    /// <summary>
    /// A group message encrypted with a sender key (<see cref="CiphertextMessage.SENDERKEY_TYPE"/>). On the wire it
    /// is a version byte, the protobuf encoded message with the sender key id, the iteration and the ciphertext,
    /// and a 64 byte signature made with the private signature key of the sender key. The protobuf members of
    /// this partial class are generated.
    /// </summary>
    public partial class SenderKeyMessage : CiphertextMessage
    {
        private static readonly int SIGNATURE_LENGTH = 64;

        private readonly uint messageVersion;
        private readonly uint keyId;
        private readonly uint iteration;
        private readonly byte[] ciphertext;
        private readonly byte[] serialized;

        /// <summary>
        /// Initializes a new instance of the <see cref="SenderKeyMessage"/> class by parsing a received message.
        /// The signature is not checked here, see <see cref="verifySignature"/>.
        /// </summary>
        /// <param name="serialized">The serialized message as received from the wire.</param>
        /// <exception cref="InvalidMessageException">Thrown when the message cannot be parsed, is incomplete or has
        /// a legacy or unknown version.</exception>
        public SenderKeyMessage(byte[] serialized)
        {
            try
            {
                byte[][] messageParts = ByteUtil.split(serialized, 1, serialized.Length - 1 - SIGNATURE_LENGTH, SIGNATURE_LENGTH);
                byte version = messageParts[0][0];
                byte[] message = messageParts[1];
                byte[] signature = messageParts[2];

                if (ByteUtil.highBitsToInt(version) < 3)
                {
                    throw new LegacyMessageException("Legacy message: " + ByteUtil.highBitsToInt(version));
                }

                if (ByteUtil.highBitsToInt(version) > CURRENT_VERSION)
                {
                    throw new InvalidMessageException("Unknown version: " + ByteUtil.highBitsToInt(version));
                }

                SenderKeyMessage senderKeyMessage = SenderKeyMessage.Parser.ParseFrom(message);

                if (senderKeyMessage.IdOneofCase == IdOneofOneofCase.None ||
                    senderKeyMessage.IterationOneofCase == IterationOneofOneofCase.None ||
                    senderKeyMessage.CiphertextOneofCase == CiphertextOneofOneofCase.None)
                {
                    throw new InvalidMessageException("Incomplete message.");
                }

                this.serialized = serialized;
                this.messageVersion = (uint)ByteUtil.highBitsToInt(version);
                this.keyId = senderKeyMessage.Id;
                this.iteration = senderKeyMessage.Iteration;
                this.ciphertext = senderKeyMessage.Ciphertext.ToByteArray();
            }
            catch (/*InvalidProtocolBufferException | Parse*/Exception e)
            {
                throw new InvalidMessageException(e);
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SenderKeyMessage"/> class for sending, serializes it with
        /// the current version and signs it.
        /// </summary>
        /// <param name="keyId">The id of the sender key the message is encrypted with.</param>
        /// <param name="iteration">The iteration of the sender chain key the message key was derived from.</param>
        /// <param name="ciphertext">The encrypted message body.</param>
        /// <param name="signatureKey">The private signature key of the sender key, used to sign the message.</param>
        public SenderKeyMessage(uint keyId, uint iteration, byte[] ciphertext, ECPrivateKey signatureKey)
        {
            byte[] version = { ByteUtil.intsToByteHighAndLow((int)CURRENT_VERSION, (int)CURRENT_VERSION) };
            byte[] message = new SenderKeyMessage
            {
                Id = keyId,
                Iteration = iteration,
                Ciphertext = ByteString.CopyFrom(ciphertext),
            }.ToByteArray();

            byte[] signature = getSignature(signatureKey, ByteUtil.combine(version, message));

            this.serialized = ByteUtil.combine(version, message, signature);
            this.messageVersion = CURRENT_VERSION;
            this.keyId = keyId;
            this.iteration = iteration;
            this.ciphertext = ciphertext;
        }

        /// <summary>
        /// Gets the id of the sender key the message is encrypted with.
        /// </summary>
        /// <returns>The sender key id.</returns>
        public uint getKeyId()
        {
            return keyId;
        }

        /// <summary>
        /// Gets the iteration of the sender chain key the message key was derived from.
        /// </summary>
        /// <returns>The iteration.</returns>
        public uint getIteration()
        {
            return iteration;
        }

        /// <summary>
        /// Gets the encrypted message body.
        /// </summary>
        /// <returns>The ciphertext.</returns>
        public byte[] getCipherText()
        {
            return ciphertext;
        }

        /// <summary>
        /// Verifies the signature of the message against the public signature key of the sender key.
        /// </summary>
        /// <param name="signatureKey">The public signature key of the sender key.</param>
        /// <exception cref="InvalidMessageException">Thrown when the signature does not verify or the key is
        /// invalid.</exception>
        public void verifySignature(ECPublicKey signatureKey)
        {
            try
            {
                byte[][] parts = ByteUtil.split(serialized, serialized.Length - SIGNATURE_LENGTH, SIGNATURE_LENGTH);

                if (!Curve.verifySignature(signatureKey, parts[0], parts[1]))
                {
                    throw new InvalidMessageException("Invalid signature!");
                }

            }
            catch (InvalidKeyException e)
            {
                throw new InvalidMessageException(e);
            }
        }

        private byte[] getSignature(ECPrivateKey signatureKey, byte[] serialized)
        {
            try
            {
                return Curve.calculateSignature(signatureKey, serialized);
            }
            catch (InvalidKeyException e)
            {
                throw new Exception(e.Message);
            }
        }

        /// <inheritdoc/>
        public override byte[] serialize()
        {
            return serialized;
        }


        /// <inheritdoc/>
        public override uint getType()
        {
            return CiphertextMessage.SENDERKEY_TYPE;
        }
    }
}
