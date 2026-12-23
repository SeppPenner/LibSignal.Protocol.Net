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
using Strilanc.Value;

namespace libsignal.protocol
{
    /// <summary>
    /// A message that starts a session (<see cref="CiphertextMessage.PREKEY_TYPE"/>). Besides the first
    /// <see cref="SignalMessage"/> it carries what the recipient needs to build the session from its pre keys:
    /// the sender registration id, the ids of the used one-time and signed pre keys, the sender base key and the
    /// sender identity key. On the wire it is a version byte followed by the protobuf encoded message. The
    /// protobuf members of this partial class are generated.
    /// </summary>
    public partial class PreKeySignalMessage : CiphertextMessage
    {
        private readonly uint version;
        private readonly uint registrationId;
        private readonly May<uint> preKeyId;
        private readonly uint signedPreKeyId;
        private readonly ECPublicKey baseKey;
        private readonly IdentityKey identityKey;
        private readonly SignalMessage message;
        private readonly byte[] serialized;

        /// <summary>
        /// Initializes a new instance of the <see cref="PreKeySignalMessage"/> class by parsing a received message.
        /// </summary>
        /// <param name="serialized">The serialized message as received from the wire.</param>
        /// <exception cref="InvalidMessageException">Thrown when the message cannot be parsed, is incomplete, has
        /// an unknown or legacy version, or contains an invalid key or an invalid inner
        /// <see cref="SignalMessage"/>.</exception>
        public PreKeySignalMessage(byte[] serialized)
        {
            try
            {
                this.version = (uint)ByteUtil.highBitsToInt(serialized[0]);

                if (this.version > CiphertextMessage.CURRENT_VERSION)
                {
                    throw new InvalidVersionException("Unknown version: " + this.version);
                }

                if (this.version < CiphertextMessage.CURRENT_VERSION) {
                throw new LegacyMessageException("Legacy version: " + this.version);
                }
                PreKeySignalMessage preKeySignalMessage = PreKeySignalMessage.Parser.ParseFrom(ByteString.CopyFrom(serialized, 1, serialized.Length - 1));

                if (
                    preKeySignalMessage.SignedPreKeyIdOneofCase == SignedPreKeyIdOneofOneofCase.None ||
                    preKeySignalMessage.BaseKeyOneofCase == BaseKeyOneofOneofCase.None ||
                    preKeySignalMessage.BaseKeyOneofCase == BaseKeyOneofOneofCase.None ||
                    preKeySignalMessage.MessageOneofCase == MessageOneofOneofCase.None)
                {
                    throw new InvalidMessageException("Incomplete message.");
                }

                this.serialized = serialized;
                this.registrationId = preKeySignalMessage.RegistrationId;
                this.preKeyId = preKeySignalMessage.PreKeyIdOneofCase == PreKeyIdOneofOneofCase.PreKeyId ? new May<uint>(preKeySignalMessage.PreKeyId) : May<uint>.NoValue;
                this.signedPreKeyId = preKeySignalMessage.SignedPreKeyIdOneofCase == SignedPreKeyIdOneofOneofCase.SignedPreKeyId ? preKeySignalMessage.SignedPreKeyId : uint.MaxValue; // -1
                this.baseKey = Curve.decodePoint(preKeySignalMessage.BaseKey.ToByteArray(), 0);
                this.identityKey = new IdentityKey(Curve.decodePoint(preKeySignalMessage.IdentityKey.ToByteArray(), 0));
                this.message = new SignalMessage(preKeySignalMessage.Message.ToByteArray());
            }
            catch (Exception e)
            {
                //(InvalidProtocolBufferException | InvalidKeyException | LegacyMessage
                throw new InvalidMessageException(e.Message);
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="PreKeySignalMessage"/> class for sending and serializes it.
        /// </summary>
        /// <param name="messageVersion">The message version, the session version.</param>
        /// <param name="registrationId">The registration id of the sending device.</param>
        /// <param name="preKeyId">The id of the recipient one-time pre key that was used, if any.</param>
        /// <param name="signedPreKeyId">The id of the recipient signed pre key that was used.</param>
        /// <param name="baseKey">The base key, the ephemeral public key of the sender for this session.</param>
        /// <param name="identityKey">The identity key of the sender.</param>
        /// <param name="message">The first <see cref="SignalMessage"/> of the session.</param>
        public PreKeySignalMessage(uint messageVersion, uint registrationId, May<uint> preKeyId,
                                    uint signedPreKeyId, ECPublicKey baseKey, IdentityKey identityKey,
                                    SignalMessage message)
        {
            this.version = messageVersion;
            this.registrationId = registrationId;
            this.preKeyId = preKeyId;
            this.signedPreKeyId = signedPreKeyId;
            this.baseKey = baseKey;
            this.identityKey = identityKey;
            this.message = message;

            PreKeySignalMessage preKeySignalMessage = new PreKeySignalMessage
            {
                SignedPreKeyId = signedPreKeyId,
                BaseKey = ByteString.CopyFrom(baseKey.serialize()),
                IdentityKey = ByteString.CopyFrom(identityKey.serialize()),
                Message = ByteString.CopyFrom(message.serialize()),
                RegistrationId = registrationId
            };

            if (preKeyId.HasValue) // .isPresent()
            {
                preKeySignalMessage.PreKeyId = preKeyId.ForceGetValue(); // get()
            }

            byte[] versionBytes = { ByteUtil.intsToByteHighAndLow((int)this.version, (int)CURRENT_VERSION) };
            byte[] messageBytes = preKeySignalMessage.ToByteArray();

            this.serialized = ByteUtil.combine(versionBytes, messageBytes);
        }

        /// <summary>
        /// Gets the message version, taken from the high four bits of the version byte.
        /// </summary>
        /// <returns>The message version.</returns>
        public uint getMessageVersion()
        {
            return version;
        }

        /// <summary>
        /// Gets the identity key of the sender.
        /// </summary>
        /// <returns>The sender identity key.</returns>
        public IdentityKey getIdentityKey()
        {
            return identityKey;
        }

        /// <summary>
        /// Gets the registration id of the sending device.
        /// </summary>
        /// <returns>The sender registration id.</returns>
        public uint getRegistrationId()
        {
            return registrationId;
        }

        /// <summary>
        /// Gets the id of the recipient one-time pre key the sender used, if it used one.
        /// </summary>
        /// <returns>The one-time pre key id, or no value if the session was built without a one-time pre
        /// key.</returns>
        public May<uint> getPreKeyId()
        {
            return preKeyId;
        }

        /// <summary>
        /// Gets the id of the recipient signed pre key the sender used.
        /// </summary>
        /// <returns>The signed pre key id.</returns>
        public uint getSignedPreKeyId()
        {
            return signedPreKeyId;
        }

        /// <summary>
        /// Gets the base key, the ephemeral public key the sender generated to build the session.
        /// </summary>
        /// <returns>The base key.</returns>
        public ECPublicKey getBaseKey()
        {
            return baseKey;
        }

        /// <summary>
        /// Gets the <see cref="SignalMessage"/> carried in this message.
        /// </summary>
        /// <returns>The inner Signal message.</returns>
        public SignalMessage getSignalMessage()
        {
            return message;
        }


        /// <inheritdoc/>
        public override byte[] serialize()
        {
            return serialized;
        }


        /// <inheritdoc/>
        public override uint getType()
        {
            return CiphertextMessage.PREKEY_TYPE;
        }
    }
}
