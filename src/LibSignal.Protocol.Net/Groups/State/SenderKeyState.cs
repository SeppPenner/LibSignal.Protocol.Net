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
using libsignal.groups.ratchet;
using libsignal.state;
using Strilanc.Value;

namespace libsignal.groups.state
{
    /// <summary>
    /// Represents the state of an individual SenderKey ratchet.
    /// </summary>
    public class SenderKeyState
	{
		private static readonly int MAX_MESSAGE_KEYS = 2000;

		private SenderKeyStateStructure senderKeyStateStructure;

		/// <summary>
		/// Initializes a new instance of the <see cref="SenderKeyState"/> class for receiving, with only the
		/// sender's public signing key.
		/// </summary>
		/// <param name="id">The sender key id.</param>
		/// <param name="iteration">The chain iteration the chain key belongs to.</param>
		/// <param name="chainKey">The sender chain key.</param>
		/// <param name="signatureKey">The sender's public signing key.</param>
		public SenderKeyState(uint id, uint iteration, byte[] chainKey, ECPublicKey signatureKey)
			: this(id, iteration, chainKey, signatureKey, May<ECPrivateKey>.NoValue)
		{
		}

		/// <summary>
		/// Initializes a new instance of the <see cref="SenderKeyState"/> class for sending, with the full
		/// signing key pair of the local client.
		/// </summary>
		/// <param name="id">The sender key id.</param>
		/// <param name="iteration">The chain iteration the chain key belongs to.</param>
		/// <param name="chainKey">The sender chain key.</param>
		/// <param name="signatureKey">The local signing key pair.</param>
		public SenderKeyState(uint id, uint iteration, byte[] chainKey, ECKeyPair signatureKey)
		: this(id, iteration, chainKey, signatureKey.getPublicKey(), new May<ECPrivateKey>(signatureKey.getPrivateKey()))
		{
		}

		private SenderKeyState(uint id, uint iteration, byte[] chainKey,
							  ECPublicKey signatureKeyPublic,
							  May<ECPrivateKey> signatureKeyPrivate)
		{
            SenderKeyStateStructure.Types.SenderChainKey senderChainKeyStructure = new SenderKeyStateStructure.Types.SenderChainKey
            {
                Iteration = iteration,
                Seed = ByteString.CopyFrom(chainKey)
            };

            SenderKeyStateStructure.Types.SenderSigningKey signingKeyStructure = new SenderKeyStateStructure.Types.SenderSigningKey
            {
                Public = ByteString.CopyFrom(signatureKeyPublic.serialize())
            };

			if (signatureKeyPrivate.HasValue)
			{
				signingKeyStructure.Private = ByteString.CopyFrom(signatureKeyPrivate.ForceGetValue().serialize());
			}

            this.senderKeyStateStructure = new SenderKeyStateStructure
            {
                SenderKeyId = id,
                SenderChainKey = senderChainKeyStructure,
                SenderSigningKey = signingKeyStructure
            };
		}

		/// <summary>
		/// Initializes a new instance of the <see cref="SenderKeyState"/> class from its stored protobuf structure.
		/// </summary>
		/// <param name="senderKeyStateStructure">The stored state structure, used directly, not copied.</param>
		public SenderKeyState(SenderKeyStateStructure senderKeyStateStructure)
		{
			this.senderKeyStateStructure = senderKeyStateStructure;
		}

		/// <summary>
		/// Gets the sender key id that identifies this state in group messages.
		/// </summary>
		/// <returns>The sender key id.</returns>
		public uint getKeyId()
		{
			return senderKeyStateStructure.SenderKeyId;
		}

		/// <summary>
		/// Gets the current sender chain key with its iteration.
		/// </summary>
		/// <returns>The current sender chain key.</returns>
		public SenderChainKey getSenderChainKey()
		{
			return new SenderChainKey(senderKeyStateStructure.SenderChainKey.Iteration,
									  senderKeyStateStructure.SenderChainKey.Seed.ToByteArray());
		}

		/// <summary>
		/// Replaces the current sender chain key, as done after a message key has been taken from the chain.
		/// </summary>
		/// <param name="chainKey">The new sender chain key.</param>
		public void setSenderChainKey(SenderChainKey chainKey)
		{
            SenderKeyStateStructure.Types.SenderChainKey senderChainKeyStructure = new SenderKeyStateStructure.Types.SenderChainKey
            {
                Iteration = chainKey.getIteration(),
                Seed = ByteString.CopyFrom(chainKey.getSeed())
            };

            this.senderKeyStateStructure.SenderChainKey = senderChainKeyStructure;
		}

		/// <summary>
		/// Gets the sender's public signing key, used to verify the signature of received group messages.
		/// </summary>
		/// <returns>The public signing key.</returns>
		/// <exception cref="InvalidKeyException">if the stored public key cannot be decoded.</exception>
		public ECPublicKey getSigningKeyPublic()
		{
			return Curve.decodePoint(senderKeyStateStructure.SenderSigningKey.Public.ToByteArray(), 0);
		}

		/// <summary>
		/// Gets the private signing key, used to sign outgoing group messages. Only a sending state created by the
		/// local client holds one.
		/// </summary>
		/// <returns>The private signing key.</returns>
		public ECPrivateKey getSigningKeyPrivate()
		{
			return Curve.decodePrivatePoint(senderKeyStateStructure.SenderSigningKey.Private.ToByteArray());
		}

		/// <summary>
		/// Checks whether a stored message key exists for the given iteration, that is whether a message of that
		/// iteration was skipped and can still be decrypted.
		/// </summary>
		/// <param name="iteration">The chain iteration to look for.</param>
		/// <returns><c>true</c> if a message key for the iteration is stored, otherwise <c>false</c>.</returns>
		public bool hasSenderMessageKey(uint iteration)
		{
			foreach (SenderKeyStateStructure.Types.SenderMessageKey senderMessageKey in senderKeyStateStructure.SenderMessageKeys)
			{
				if (senderMessageKey.Iteration == iteration) return true;
			}

			return false;
		}

		/// <summary>
		/// Stores the message key of a skipped iteration, so an out of order message can be decrypted later. At most
		/// 2000 message keys are kept, the oldest one is dropped when the limit is exceeded.
		/// </summary>
		/// <param name="senderMessageKey">The message key to store.</param>
		public void addSenderMessageKey(SenderMessageKey senderMessageKey)
		{
            SenderKeyStateStructure.Types.SenderMessageKey senderMessageKeyStructure = new SenderKeyStateStructure.Types.SenderMessageKey
            {
                Iteration = senderMessageKey.getIteration(),
                Seed = ByteString.CopyFrom(senderMessageKey.getSeed())
            };
            this.senderKeyStateStructure.SenderMessageKeys.Add(senderMessageKeyStructure);

			if (senderKeyStateStructure.SenderMessageKeys.Count > MAX_MESSAGE_KEYS)
			{
                senderKeyStateStructure.SenderMessageKeys.RemoveAt(0);
			}
		}

		/// <summary>
		/// Removes the stored message key for the given iteration and returns it, so each skipped message key can be
		/// used only once.
		/// </summary>
		/// <param name="iteration">The chain iteration of the message key.</param>
		/// <returns>The removed message key, or <c>null</c> if no key for the iteration is stored.</returns>
		public SenderMessageKey removeSenderMessageKey(uint iteration)
		{
			LinkedList<SenderKeyStateStructure.Types.SenderMessageKey> keys = new LinkedList<SenderKeyStateStructure.Types.SenderMessageKey>(senderKeyStateStructure.SenderMessageKeys);
			IEnumerator<SenderKeyStateStructure.Types.SenderMessageKey> iterator = keys.GetEnumerator(); // iterator();

			SenderKeyStateStructure.Types.SenderMessageKey result = null;

			while (iterator.MoveNext()) // hastNext
			{
				SenderKeyStateStructure.Types.SenderMessageKey senderMessageKey = iterator.Current; // next();

				if (senderMessageKey.Iteration == iteration) //senderMessageKey.getIteration()
				{
					result = senderMessageKey;
					keys.Remove(senderMessageKey); //iterator.remove();
					break;
				}
			}

            this.senderKeyStateStructure.SenderMessageKeys.Clear();
            this.senderKeyStateStructure.SenderMessageKeys.AddRange(keys);

			if (result != null)
			{
				return new SenderMessageKey(result.Iteration, result.Seed.ToByteArray());
			}
			else
			{
				return null;
			}
		}

		/// <summary>
		/// Gets the protobuf structure that backs this state, used for serialization.
		/// </summary>
		/// <returns>The underlying state structure, not a copy.</returns>
		public SenderKeyStateStructure getStructure()
		{
			return senderKeyStateStructure;
		}
	}
}
