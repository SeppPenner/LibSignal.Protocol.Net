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
    /// The message that distributes a sender key to the members of a group
    /// (<see cref="CiphertextMessage.SENDERKEY_DISTRIBUTION_TYPE"/>). It carries the sender key id, the current
    /// iteration and chain key of the sender chain and the public signature key, and is meant to be sent to each
    /// member through the pairwise sessions. On the wire it is a version byte followed by the protobuf encoded
    /// message. The protobuf members of this partial class are generated.
    /// </summary>
    public partial class SenderKeyDistributionMessage : CiphertextMessage
    {
        private readonly uint id;
        private readonly uint iteration;
        private readonly byte[] chainKey;
        private readonly ECPublicKey signatureKey;
        private readonly byte[] serialized;

        /// <summary>
        /// Initializes a new instance of the <see cref="SenderKeyDistributionMessage"/> class for sending and
        /// serializes it with the current version.
        /// </summary>
        /// <param name="id">The id of the sender key.</param>
        /// <param name="iteration">The current iteration of the sender chain key.</param>
        /// <param name="chainKey">The current sender chain key.</param>
        /// <param name="signatureKey">The public signature key of the sender key.</param>
        public SenderKeyDistributionMessage(uint id, uint iteration, byte[] chainKey, ECPublicKey signatureKey)
        {
            byte[] version = { ByteUtil.intsToByteHighAndLow((int)CURRENT_VERSION, (int)CURRENT_VERSION) };
            byte[] protobuf = new SenderKeyDistributionMessage
            {
                Id = id,
                Iteration = iteration,
                ChainKey = ByteString.CopyFrom(chainKey),
                SigningKey = ByteString.CopyFrom(signatureKey.serialize())

            }.ToByteArray();

            this.id = id;
            this.iteration = iteration;
            this.chainKey = chainKey;
            this.signatureKey = signatureKey;
            this.serialized = ByteUtil.combine(version, protobuf);
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SenderKeyDistributionMessage"/> class by parsing a
        /// received message.
        /// </summary>
        /// <param name="serialized">The serialized message as received from the wire.</param>
        /// <exception cref="InvalidMessageException">Thrown when the message cannot be parsed, is incomplete, has a
        /// legacy or unknown version, or carries an invalid signature key.</exception>
        public SenderKeyDistributionMessage(byte[] serialized)
        {
            try
            {
                byte[][] messageParts = ByteUtil.split(serialized, 1, serialized.Length - 1);
                byte version = messageParts[0][0];
                byte[] message = messageParts[1];

                if (ByteUtil.highBitsToInt(version) < CiphertextMessage.CURRENT_VERSION)
                {
                    throw new LegacyMessageException("Legacy message: " + ByteUtil.highBitsToInt(version));
                }

                if (ByteUtil.highBitsToInt(version) > CURRENT_VERSION)
                {
                    throw new InvalidMessageException("Unknown version: " + ByteUtil.highBitsToInt(version));
                }

                SenderKeyDistributionMessage distributionMessage = SenderKeyDistributionMessage.Parser.ParseFrom(message);

                if (distributionMessage.IdOneofCase == IdOneofOneofCase.None ||
                    distributionMessage.IterationOneofCase == IterationOneofOneofCase.None ||
                    distributionMessage.ChainKeyOneofCase == ChainKeyOneofOneofCase.None ||
                    distributionMessage.SigningKeyOneofCase == SigningKeyOneofOneofCase.None)
                {
                    throw new InvalidMessageException("Incomplete message.");
                }

                this.serialized = serialized;
                this.id = distributionMessage.Id;
                this.iteration = distributionMessage.Iteration;
                this.chainKey = distributionMessage.ChainKey.ToByteArray();
                this.signatureKey = Curve.decodePoint(distributionMessage.SigningKey.ToByteArray(), 0);
            }
            catch (Exception e)
            {
                //InvalidProtocolBufferException | InvalidKey
                throw new InvalidMessageException(e);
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
            return SENDERKEY_DISTRIBUTION_TYPE;
        }

        /// <summary>
        /// Gets the iteration of the sender chain key carried in this message.
        /// </summary>
        /// <returns>The iteration.</returns>
        public uint getIteration()
        {
            return iteration;
        }

        /// <summary>
        /// Gets the sender chain key, from which the receivers derive the message keys of this and later
        /// iterations.
        /// </summary>
        /// <returns>The chain key.</returns>
        public byte[] getChainKey()
        {
            return chainKey;
        }

        /// <summary>
        /// Gets the public signature key the receivers use to verify the signatures of the
        /// <see cref="SenderKeyMessage"/>s of this sender key.
        /// </summary>
        /// <returns>The public signature key.</returns>
        public ECPublicKey getSignatureKey()
        {
            return signatureKey;
        }

        /// <summary>
        /// Gets the id of the sender key.
        /// </summary>
        /// <returns>The sender key id.</returns>
        public uint getId()
        {
            return id;
        }
    }
}
