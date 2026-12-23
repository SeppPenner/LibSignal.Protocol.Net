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

using System.Collections.Generic;
using Google.Protobuf;
using libsignal.ecc;
using libsignal.groups.state;
using libsignal.state;

namespace libsignal.groups
{
    /// <summary>
    /// A durable representation of a set of SenderKeyStates for a specific SenderKeyName.
    /// </summary>
    public class SenderKeyRecord
    {
        private static readonly int MAX_STATES = 5;

        private LinkedList<SenderKeyState> senderKeyStates = new LinkedList<SenderKeyState>();

        /// <summary>
        /// Initializes a new, empty instance of the <see cref="SenderKeyRecord"/> class.
        /// </summary>
        public SenderKeyRecord() { }

        /// <summary>
        /// Initializes a new instance of the <see cref="SenderKeyRecord"/> class from its serialized protobuf form.
        /// </summary>
        /// <param name="serialized">A record previously produced by <see cref="serialize"/>.</param>
        /// <exception cref="InvalidProtocolBufferException">if the data is not a valid serialized record.</exception>
        public SenderKeyRecord(byte[] serialized)
        {
            SenderKeyRecordStructure senderKeyRecordStructure = SenderKeyRecordStructure.Parser.ParseFrom(serialized);

            foreach (SenderKeyStateStructure structure in senderKeyRecordStructure.SenderKeyStates)
            {
                this.senderKeyStates.AddFirst(new SenderKeyState(structure));
            }
        }

        /// <summary>
        /// Gets a value indicating whether the record holds no sender key state, that is no group session exists
        /// for its sender key name.
        /// </summary>
        /// <returns><c>true</c> if the record holds no state, otherwise <c>false</c>.</returns>
        public bool isEmpty()
        {
            return senderKeyStates.Count == 0;
        }

        /// <summary>
        /// Gets the first sender key state of the record. After <see cref="addSenderKeyState"/> or
        /// <see cref="setSenderKeyState"/> this is the state that was added last, the one used for encrypting.
        /// </summary>
        /// <returns>The first sender key state.</returns>
        /// <exception cref="InvalidKeyIdException">if the record is empty.</exception>
        public SenderKeyState getSenderKeyState()
        {
            if (!isEmpty())
            {
                return senderKeyStates.First.Value;
            }
            else
            {
                throw new InvalidKeyIdException("No key state in record!");
            }
        }

        /// <summary>
        /// Gets the sender key state with the given key id, as referenced by a received
        /// <see cref="libsignal.protocol.SenderKeyMessage"/>.
        /// </summary>
        /// <param name="keyId">The sender key id to look up.</param>
        /// <returns>The matching sender key state.</returns>
        /// <exception cref="InvalidKeyIdException">if the record holds no state with that key id.</exception>
        public SenderKeyState getSenderKeyState(uint keyId)
        {
            foreach (SenderKeyState state in senderKeyStates)
            {
                if (state.getKeyId() == keyId)
                {
                    return state;
                }
            }

            throw new InvalidKeyIdException("No keys for: " + keyId);
        }

        /// <summary>
        /// Adds a receiving sender key state at the front of the record, as done when a
        /// <see cref="libsignal.protocol.SenderKeyDistributionMessage"/> is processed. The record keeps at most five
        /// states, the oldest one is dropped when the limit is exceeded.
        /// </summary>
        /// <param name="id">The sender key id.</param>
        /// <param name="iteration">The chain iteration the chain key belongs to.</param>
        /// <param name="chainKey">The sender chain key.</param>
        /// <param name="signatureKey">The sender's public signing key, used to verify its group messages.</param>
        public void addSenderKeyState(uint id, uint iteration, byte[] chainKey, ECPublicKey signatureKey)
        {
            senderKeyStates.AddFirst(new SenderKeyState(id, iteration, chainKey, signatureKey));

            if (senderKeyStates.Count > MAX_STATES)
            {
                senderKeyStates.RemoveLast();
            }
        }

        /// <summary>
        /// Replaces all states of the record with a single sending sender key state, as done when the local client
        /// creates its own group session.
        /// </summary>
        /// <param name="id">The sender key id.</param>
        /// <param name="iteration">The chain iteration the chain key belongs to.</param>
        /// <param name="chainKey">The sender chain key.</param>
        /// <param name="signatureKey">The local signing key pair, used to sign outgoing group messages.</param>
        public void setSenderKeyState(uint id, uint iteration, byte[] chainKey, ECKeyPair signatureKey)
        {
            senderKeyStates.Clear();
            senderKeyStates.AddFirst(new SenderKeyState(id, iteration, chainKey, signatureKey));
        }

        /// <summary>
        /// Serializes the record and all its states into the protobuf form used for storage.
        /// </summary>
        /// <returns>The serialized record.</returns>
        public byte[] serialize()
        {
            SenderKeyRecordStructure recordStructure = new SenderKeyRecordStructure
            {

            };

            foreach (SenderKeyState senderKeyState in senderKeyStates)
            {
                recordStructure.SenderKeyStates.Add(senderKeyState.getStructure());
            }

            return recordStructure.ToByteArray();
        }
    }
}
