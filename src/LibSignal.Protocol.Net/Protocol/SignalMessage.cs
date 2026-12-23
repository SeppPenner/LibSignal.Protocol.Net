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
using System.IO;
using System.Linq;
using Google.Protobuf;
using libsignal.ecc;
using libsignal.util;

namespace libsignal.protocol
{
    /// <summary>
    /// A Double Ratchet message of an established session (<see cref="CiphertextMessage.WHISPER_TYPE"/>). On the
    /// wire it is a version byte, the protobuf encoded message with the sender ratchet key, the counters and the
    /// ciphertext, and an 8 byte MAC. The protobuf members of this partial class are generated.
    /// </summary>
    public partial class SignalMessage : CiphertextMessage
    {
        private static readonly int MAC_LENGTH = 8;

        private readonly uint messageVersion;
        private readonly ECPublicKey senderRatchetKey;
        private readonly uint counter;
        private readonly uint previousCounter;
        private readonly byte[] ciphertext;
        private readonly byte[] serialized;

        /// <summary>
        /// Initializes a new instance of the <see cref="SignalMessage"/> class by parsing a received message. The
        /// MAC is not checked here, see <see cref="verifyMac"/>.
        /// </summary>
        /// <param name="serialized">The serialized message as received from the wire.</param>
        /// <exception cref="InvalidMessageException">Thrown when the message cannot be parsed, is incomplete, has a
        /// legacy or unknown version, or carries an invalid sender ratchet key.</exception>
        public SignalMessage(byte[] serialized)
        {
            try
            {
                byte[][] messageParts = ByteUtil.split(serialized, 1, serialized.Length - 1 - MAC_LENGTH, MAC_LENGTH);
                byte version = messageParts[0][0];
                byte[] message = messageParts[1];
                byte[] mac = messageParts[2];

                if (ByteUtil.highBitsToInt(version) < CURRENT_VERSION)
                {
                    throw new LegacyMessageException("Legacy message: " + ByteUtil.highBitsToInt(version));
                }

                if (ByteUtil.highBitsToInt(version) > CURRENT_VERSION)
                {
                    throw new InvalidMessageException("Unknown version: " + ByteUtil.highBitsToInt(version));
                }

                SignalMessage signalMessage = SignalMessage.Parser.ParseFrom(message);

                if (signalMessage.CiphertextOneofCase == CiphertextOneofOneofCase.None ||
                    signalMessage.CounterOneofCase == CounterOneofOneofCase.None ||
                    signalMessage.RatchedKeyOneofCase == RatchedKeyOneofOneofCase.None)
                {
                    throw new InvalidMessageException("Incomplete message.");
                }

                this.serialized = serialized;
                this.senderRatchetKey = Curve.decodePoint(signalMessage.RatchetKey.ToByteArray(), 0);
                this.messageVersion = (uint)ByteUtil.highBitsToInt(version);
                this.counter = signalMessage.Counter;
                this.previousCounter = signalMessage.PreviousCounter;
                this.ciphertext = signalMessage.Ciphertext.ToByteArray();
            }
            catch (/*InvalidProtocolBufferException | InvalidKeyException | Parse*/Exception e)
            {
                throw new InvalidMessageException(e);
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SignalMessage"/> class for sending, serializes it and
        /// computes its MAC.
        /// </summary>
        /// <param name="messageVersion">The message version, the session version.</param>
        /// <param name="macKey">The MAC key of the message keys this message is encrypted with.</param>
        /// <param name="senderRatchetKey">The current ratchet public key of the sender.</param>
        /// <param name="counter">The index of the message in the current sending chain.</param>
        /// <param name="previousCounter">The length of the previous sending chain.</param>
        /// <param name="ciphertext">The encrypted message body.</param>
        /// <param name="senderIdentityKey">The identity key of the sender, part of the MAC input.</param>
        /// <param name="receiverIdentityKey">The identity key of the receiver, part of the MAC input.</param>
        public SignalMessage(uint messageVersion, byte[] macKey, ECPublicKey senderRatchetKey,
                              uint counter, uint previousCounter, byte[] ciphertext,
                              IdentityKey senderIdentityKey,
                              IdentityKey receiverIdentityKey)
        {
            byte[] version = { ByteUtil.intsToByteHighAndLow((int)messageVersion, (int)CURRENT_VERSION) };
            byte[] message = new SignalMessage
            {
                ratchedKeyOneofCase_ = RatchedKeyOneofOneofCase.RatchetKey,
                RatchetKey = ByteString.CopyFrom(senderRatchetKey.serialize()), //TODO serialize ok?
                counterOneofCase_ = CounterOneofOneofCase.Counter,
                Counter = counter,
                previousCounterOneofCase_ = PreviousCounterOneofOneofCase.PreviousCounter,
                PreviousCounter = previousCounter,
                ciphertextOneofCase_ = CiphertextOneofOneofCase.Ciphertext,
                Ciphertext = ByteString.CopyFrom(ciphertext),
            }.ToByteArray();

            byte[] mac = getMac(senderIdentityKey, receiverIdentityKey, macKey, ByteUtil.combine(version, message));

            this.serialized = ByteUtil.combine(version, message, mac);
            this.senderRatchetKey = senderRatchetKey;
            this.counter = counter;
            this.previousCounter = previousCounter;
            this.ciphertext = ciphertext;
            this.messageVersion = messageVersion;
        }

        /// <summary>
        /// Gets the ratchet public key of the sender, which drives the Diffie-Hellman ratchet step on the receiver
        /// side.
        /// </summary>
        /// <returns>The sender ratchet key.</returns>
        public ECPublicKey getSenderRatchetKey()
        {
            return senderRatchetKey;
        }

        /// <summary>
        /// Gets the message version, taken from the high four bits of the version byte.
        /// </summary>
        /// <returns>The message version.</returns>
        public uint getMessageVersion()
        {
            return messageVersion;
        }

        /// <summary>
        /// Gets the index of the message in the sending chain, used to derive or look up its message keys.
        /// </summary>
        /// <returns>The message counter.</returns>
        public uint getCounter()
        {
            return counter;
        }

        /// <summary>
        /// Gets the encrypted message body.
        /// </summary>
        /// <returns>The ciphertext.</returns>
        public byte[] getBody()
        {
            return ciphertext;
        }

        /// <summary>
        /// Verifies the MAC of the message. The MAC is HMAC-SHA256 over the sender identity key, the receiver
        /// identity key and the serialized message without the MAC, truncated to 8 bytes.
        /// </summary>
        /// <param name="senderIdentityKey">The identity key of the sender.</param>
        /// <param name="receiverIdentityKey">The identity key of the receiver.</param>
        /// <param name="macKey">The MAC key of the message keys for this message.</param>
        /// <exception cref="InvalidMessageException">Thrown when the MAC does not match.</exception>
        public void verifyMac(IdentityKey senderIdentityKey,
                        IdentityKey receiverIdentityKey, byte[] macKey)
        {
            byte[][] parts = ByteUtil.split(serialized, serialized.Length - MAC_LENGTH, MAC_LENGTH);
            byte[] ourMac = getMac(senderIdentityKey, receiverIdentityKey, macKey, parts[0]);
            byte[] theirMac = parts[1];

            if (!Enumerable.SequenceEqual(ourMac, theirMac))
            {
                throw new InvalidMessageException("Bad Mac!");
            }
        }

        private byte[] getMac(IdentityKey senderIdentityKey,
                        IdentityKey receiverIdentityKey,
                        byte[] macKey, byte[] serialized)
        {
            try
            {
                MemoryStream stream = new MemoryStream();
                byte[] sik = senderIdentityKey.getPublicKey().serialize();
                stream.Write(sik, 0, sik.Length);
                byte[] rik = receiverIdentityKey.getPublicKey().serialize();
                stream.Write(rik, 0, rik.Length);

                stream.Write(serialized, 0, serialized.Length);
                byte[] fullMac = Sign.sha256sum(macKey, stream.ToArray());
                return ByteUtil.trim(fullMac, MAC_LENGTH);
            }
            catch (/*NoSuchAlgorithmException | java.security.InvalidKey*/Exception e)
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
            return CiphertextMessage.WHISPER_TYPE;
        }

        /// <summary>
        /// Checks whether a serialized message was written with a message version other than
        /// <see cref="CiphertextMessage.CURRENT_VERSION"/>.
        /// </summary>
        /// <param name="message">The serialized message.</param>
        /// <returns><c>true</c> if the message holds at least one byte and its version differs from the current
        /// version, otherwise <c>false</c>.</returns>
        public static bool isLegacy(byte[] message)
        {
            return message != null && message.Length >= 1 &&
                ByteUtil.highBitsToInt(message[0]) != CURRENT_VERSION;
        }
    }
}
