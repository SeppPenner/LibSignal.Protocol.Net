using System;
using System.Collections.Generic;
using System.Diagnostics;
using Google.Protobuf;
using libsignal.ecc;
using libsignal.kdf;
using libsignal.ratchet;
using libsignal.util;
using Strilanc.Value;
using static libsignal.state.SessionStructure;
using static libsignal.state.SessionStructure.Types;

namespace libsignal.state
{
    /// <summary>
    /// The state of one Signal protocol session with a remote device: the session version, both identity keys, the
    /// root key, the sending chain and the receiving chains of the Double Ratchet, the message keys kept for messages
    /// that arrive out of order, an unacknowledged pre key message and a pending key exchange. It wraps the protobuf
    /// <see cref="SessionStructure"/> that a <see cref="SessionRecord"/> persists.
    /// </summary>
    public class SessionState
	{
		private static readonly int MAX_MESSAGE_KEYS = 2000;

		private SessionStructure sessionStructure;

		/// <summary>
		/// Initializes a new instance of the <see cref="SessionState"/> class with an empty session structure.
		/// </summary>
		public SessionState()
		{
            this.sessionStructure = new SessionStructure { };
		}

		/// <summary>
		/// Initializes a new instance of the <see cref="SessionState"/> class that wraps the given session structure
		/// without copying it.
		/// </summary>
		/// <param name="sessionStructure">The protobuf session structure, for example read from a serialized
		/// <see cref="SessionRecord"/>.</param>
		public SessionState(SessionStructure sessionStructure)
		{
			this.sessionStructure = sessionStructure;
		}

		/// <summary>
		/// Initializes a new instance of the <see cref="SessionState"/> class as a copy of another session state.
		/// </summary>
		/// <param name="copy">The session state whose session structure is copied.</param>
		public SessionState(SessionState copy)
		{
            this.sessionStructure = new SessionStructure(copy.sessionStructure);
		}

		/// <summary>
		/// Gets the underlying protobuf session structure.
		/// </summary>
		/// <returns>The session structure itself, not a copy.</returns>
		public SessionStructure getStructure()
		{
			return sessionStructure;
		}

		/// <summary>
		/// Gets the base key Alice used to set up this session. It identifies the session when a pre key message is
		/// received again.
		/// </summary>
		/// <returns>The serialized public base key of Alice.</returns>
		public byte[] getAliceBaseKey()
		{
			return this.sessionStructure.AliceBaseKey.ToByteArray();
		}

		/// <summary>
		/// Sets the base key Alice used to set up this session.
		/// </summary>
		/// <param name="aliceBaseKey">The serialized public base key of Alice.</param>
		public void setAliceBaseKey(byte[] aliceBaseKey)
		{
            this.sessionStructure.AliceBaseKey = ByteString.CopyFrom(aliceBaseKey);									 
		}

		/// <summary>
		/// Sets the protocol version of this session.
		/// </summary>
		/// <param name="version">The session version.</param>
		public void setSessionVersion(uint version)
		{
            this.sessionStructure.SessionVersion = version;
		}

		/// <summary>
		/// Gets the protocol version of this session.
		/// </summary>
		/// <returns>The session version, or 2 if no version is stored.</returns>
		public uint getSessionVersion()
		{
			uint sessionVersion = this.sessionStructure.SessionVersion;

			if (sessionVersion == 0) return 2;
			else return sessionVersion;
		}

		/// <summary>
		/// Sets the identity key of the remote party of this session.
		/// </summary>
		/// <param name="identityKey">The remote identity key.</param>
		public void setRemoteIdentityKey(IdentityKey identityKey)
		{
            this.sessionStructure.RemoteIdentityPublic = ByteString.CopyFrom(identityKey.serialize());
		}

		/// <summary>
		/// Sets the local identity key used in this session.
		/// </summary>
		/// <param name="identityKey">The public part of the local identity key.</param>
		public void setLocalIdentityKey(IdentityKey identityKey)
		{
			this.sessionStructure.LocalIdentityPublic = ByteString.CopyFrom(identityKey.serialize());
		}

		/// <summary>
		/// Gets the identity key of the remote party of this session.
		/// </summary>
		/// <returns>The remote identity key, or null if none is stored or the stored key cannot be decoded.</returns>
		public IdentityKey getRemoteIdentityKey()
		{
			try
			{
				if (this.sessionStructure.RemoteIdentityPublicOneofCase == RemoteIdentityPublicOneofOneofCase.None)
				{
					return null;
				}

				return new IdentityKey(this.sessionStructure.RemoteIdentityPublic.ToByteArray(), 0);
			}
			catch (InvalidKeyException e)
			{
				Debug.WriteLine(e.ToString(), "SessionRecordV2");
				return null;
			}
		}

		/// <summary>
		/// Gets the local identity key used in this session.
		/// </summary>
		/// <returns>The public part of the local identity key.</returns>
		public IdentityKey getLocalIdentityKey()
		{
			try
			{
				return new IdentityKey(this.sessionStructure.LocalIdentityPublic.ToByteArray(), 0);
			}
			catch (InvalidKeyException e)
			{
				throw new Exception(e.Message);
			}
		}

		/// <summary>
		/// Gets the index of the last message key of the previous sending chain, which is sent as the previous counter
		/// in every outgoing <see cref="libsignal.protocol.SignalMessage"/>.
		/// </summary>
		/// <returns>The previous counter.</returns>
		public uint getPreviousCounter()
		{
			return sessionStructure.PreviousCounter;
		}

		/// <summary>
		/// Sets the index of the last message key of the previous sending chain, done when the sending chain is
		/// replaced by a ratchet step.
		/// </summary>
		/// <param name="previousCounter">The previous counter.</param>
		public void setPreviousCounter(uint previousCounter)
		{
			this.sessionStructure.PreviousCounter = previousCounter;
		}

		/// <summary>
		/// Gets the current root key of the Double Ratchet, bound to the key derivation function of the session
		/// version.
		/// </summary>
		/// <returns>The root key.</returns>
		public RootKey getRootKey()
		{
			return new RootKey(HKDF.createFor(getSessionVersion()),
							   this.sessionStructure.RootKey.ToByteArray());
		}

		/// <summary>
		/// Sets the root key of the Double Ratchet.
		/// </summary>
		/// <param name="rootKey">The new root key.</param>
		public void setRootKey(RootKey rootKey)
		{
            this.sessionStructure.RootKey = ByteString.CopyFrom(rootKey.getKeyBytes());
		}

		/// <summary>
		/// Gets the public ratchet key of the current sending chain, which is sent with every outgoing message.
		/// </summary>
		/// <returns>The public sender ratchet key.</returns>
		public ECPublicKey getSenderRatchetKey()
		{
			try
			{
				return Curve.decodePoint(sessionStructure.SenderChain.SenderRatchetKey.ToByteArray(), 0);
			}
			catch (InvalidKeyException e)
			{
				throw new Exception(e.Message);
			}
		}

		/// <summary>
		/// Gets the ratchet key pair of the current sending chain.
		/// </summary>
		/// <returns>The sender ratchet key pair.</returns>
		public ECKeyPair getSenderRatchetKeyPair()
		{
			ECPublicKey publicKey = getSenderRatchetKey();
			ECPrivateKey privateKey = Curve.decodePrivatePoint(sessionStructure.SenderChain
																			   .SenderRatchetKeyPrivate
																			   .ToByteArray());

			return new ECKeyPair(publicKey, privateKey);
		}

		/// <summary>
		/// Checks whether this session has a receiving chain for the given ratchet key of the remote party.
		/// </summary>
		/// <param name="senderEphemeral">The ratchet key the remote party sent with its message.</param>
		/// <returns>true if a receiving chain for that key exists, otherwise false.</returns>
		public bool hasReceiverChain(ECPublicKey senderEphemeral)
		{
			return getReceiverChain(senderEphemeral) != null;
		}

		/// <summary>
		/// Checks whether this session has a sending chain, that is whether it can encrypt messages.
		/// </summary>
		/// <returns>true if a sending chain is set, otherwise false.</returns>
		public bool hasSenderChain()
		{
			return sessionStructure.SenderChainOneofCase == SenderChainOneofOneofCase.SenderChain;
		}

		private Pair<Chain, uint> getReceiverChain(ECPublicKey senderEphemeral)
		{
			IList<Chain> receiverChains = sessionStructure.ReceiverChains;
			uint index = 0;

			foreach (Chain receiverChain in receiverChains)
			{
				try
				{
					ECPublicKey chainSenderRatchetKey = Curve.decodePoint(receiverChain.SenderRatchetKey.ToByteArray(), 0);

					if (chainSenderRatchetKey.Equals(senderEphemeral))
					{
						return new Pair<Chain, uint>(receiverChain, index);
					}
				}
				catch (InvalidKeyException e)
				{
					Debug.WriteLine(e.ToString(), "SessionRecordV2");
				}

				index++;
			}

			return null;
		}

		/// <summary>
		/// Gets the current chain key of the receiving chain for the given ratchet key of the remote party. The
		/// receiving chain must exist, see <see cref="hasReceiverChain(ECPublicKey)"/>.
		/// </summary>
		/// <param name="senderEphemeral">The ratchet key the remote party sent with its message.</param>
		/// <returns>The chain key of that receiving chain.</returns>
		public ChainKey getReceiverChainKey(ECPublicKey senderEphemeral)
		{
			Pair<Chain, uint> receiverChainAndIndex = getReceiverChain(senderEphemeral);
			Chain receiverChain = receiverChainAndIndex.first();

			if (receiverChain == null)
			{
				return null;
			}
			else
			{
				return new ChainKey(HKDF.createFor(getSessionVersion()),
									receiverChain.ChainKey.Key.ToByteArray(),
									receiverChain.ChainKey.Index);
			}
		}

		/// <summary>
		/// Adds a receiving chain for a new ratchet key of the remote party. Only the five most recent receiving
		/// chains are kept, older ones are dropped.
		/// </summary>
		/// <param name="senderRatchetKey">The ratchet key of the remote party the chain belongs to.</param>
		/// <param name="chainKey">The initial chain key of the receiving chain.</param>
		public void addReceiverChain(ECPublicKey senderRatchetKey, ChainKey chainKey)
		{
            Chain.Types.ChainKey chainKeyStructure = new Chain.Types.ChainKey
            {
                Key = ByteString.CopyFrom(chainKey.getKey()),
                Index = chainKey.getIndex()
            };

            Chain chain = new Chain
            {
                ChainKey = chainKeyStructure,
                SenderRatchetKey = ByteString.CopyFrom(senderRatchetKey.serialize())
            };
            this.sessionStructure.ReceiverChains.Add(chain);

			while (this.sessionStructure.ReceiverChains.Count > 5)
			{
                this.sessionStructure.ReceiverChains.RemoveAt(0); //TODO why was here a TODO?
			}
		}

		/// <summary>
		/// Replaces the sending chain with a new one, used when the session is initialized and in every ratchet step.
		/// </summary>
		/// <param name="senderRatchetKeyPair">The new local ratchet key pair of the sending chain.</param>
		/// <param name="chainKey">The initial chain key of the sending chain.</param>
		public void setSenderChain(ECKeyPair senderRatchetKeyPair, ChainKey chainKey)
		{
            Chain.Types.ChainKey chainKeyStructure = new Chain.Types.ChainKey
            {
                Key = ByteString.CopyFrom(chainKey.getKey()),
                Index = chainKey.getIndex()
            };

            Chain senderChain = new Chain
            {
                SenderRatchetKey = ByteString.CopyFrom(senderRatchetKeyPair.getPublicKey().serialize()),
                SenderRatchetKeyPrivate = ByteString.CopyFrom(senderRatchetKeyPair.getPrivateKey().serialize()),
                ChainKey = chainKeyStructure
            };

            this.sessionStructure.SenderChain = senderChain;
		}

		/// <summary>
		/// Gets the current chain key of the sending chain.
		/// </summary>
		/// <returns>The sender chain key.</returns>
		public ChainKey getSenderChainKey()
		{
			Chain.Types.ChainKey chainKeyStructure = sessionStructure.SenderChain.ChainKey;
			return new ChainKey(HKDF.createFor(getSessionVersion()),
								chainKeyStructure.Key.ToByteArray(), chainKeyStructure.Index);
		}


		/// <summary>
		/// Advances the sending chain to the given chain key, done after a message key was derived for an outgoing
		/// message.
		/// </summary>
		/// <param name="nextChainKey">The next chain key of the sending chain.</param>
		public void setSenderChainKey(ChainKey nextChainKey)
		{
            Chain.Types.ChainKey chainKey = new Chain.Types.ChainKey
            {
                Key = ByteString.CopyFrom(nextChainKey.getKey()),
                Index = nextChainKey.getIndex()
            };

            sessionStructure.SenderChain.ChainKey = chainKey;
		}

		/// <summary>
		/// Checks whether message keys for the given message counter are kept in the receiving chain of the given
		/// ratchet key. Such keys are kept for messages that have been skipped and may still arrive out of order.
		/// </summary>
		/// <param name="senderEphemeral">The ratchet key the remote party sent with its message.</param>
		/// <param name="counter">The counter of the message.</param>
		/// <returns>true if message keys for that counter are kept, otherwise false.</returns>
		public bool hasMessageKeys(ECPublicKey senderEphemeral, uint counter)
		{
			Pair<Chain, uint> chainAndIndex = getReceiverChain(senderEphemeral);
			Chain chain = chainAndIndex.first();

			if (chain == null)
			{
				return false;
			}

			IList<Chain.Types.MessageKey> messageKeyList = chain.MessageKeys;

			foreach (Chain.Types.MessageKey messageKey in messageKeyList)
			{
				if (messageKey.Index == counter)
				{
					return true;
				}
			}

			return false;
		}

		/// <summary>
		/// Removes the kept message keys for the given message counter from the receiving chain of the given ratchet
		/// key and returns them, so that each message key is used only once.
		/// </summary>
		/// <param name="senderEphemeral">The ratchet key the remote party sent with its message.</param>
		/// <param name="counter">The counter of the message.</param>
		/// <returns>The removed message keys, or null if none were kept for that counter.</returns>
		public MessageKeys removeMessageKeys(ECPublicKey senderEphemeral, uint counter)
		{
			Pair<Chain, uint> chainAndIndex = getReceiverChain(senderEphemeral);
			Chain chain = chainAndIndex.first();

			if (chain == null)
			{
				return null;
			}

			List<Chain.Types.MessageKey> messageKeyList = new List<Chain.Types.MessageKey>(chain.MessageKeys);
			IEnumerator<Chain.Types.MessageKey> messageKeyIterator = messageKeyList.GetEnumerator();
			MessageKeys result = null;

			while (messageKeyIterator.MoveNext()) //hasNext()
			{
				Chain.Types.MessageKey messageKey = messageKeyIterator.Current; // next()

				if (messageKey.Index == counter)
				{
					result = new MessageKeys(messageKey.CipherKey.ToByteArray(),
											messageKey.MacKey.ToByteArray(),
											 messageKey.Iv.ToByteArray(),
											 messageKey.Index);

					messageKeyList.Remove(messageKey); //messageKeyIterator.remove();
					break;
				}
			}

            chain.MessageKeys.Clear();
            chain.MessageKeys.AddRange(messageKeyList);

            sessionStructure.ReceiverChains[(int)chainAndIndex.second()] = chain;
            return result;
		}

		/// <summary>
		/// Keeps the message keys of a skipped message in the receiving chain of the given ratchet key, so that the
		/// message can still be decrypted when it arrives out of order. At most 2000 message keys are kept per chain,
		/// the oldest one is dropped.
		/// </summary>
		/// <param name="senderEphemeral">The ratchet key of the receiving chain.</param>
		/// <param name="messageKeys">The message keys to keep, including their counter.</param>
		public void setMessageKeys(ECPublicKey senderEphemeral, MessageKeys messageKeys)
		{
			Pair<Chain, uint> chainAndIndex = getReceiverChain(senderEphemeral);
			Chain chain = chainAndIndex.first();
            Chain.Types.MessageKey messageKeyStructure = new Chain.Types.MessageKey
            {
                CipherKey = ByteString.CopyFrom(messageKeys.getCipherKey()),
                MacKey = ByteString.CopyFrom(messageKeys.getMacKey()),
                Index = messageKeys.getCounter(),
                Iv = ByteString.CopyFrom(messageKeys.getIv())
            };

            chain.MessageKeys.Add(messageKeyStructure);
			if (chain.MessageKeys.Count > MAX_MESSAGE_KEYS)
			{
                chain.MessageKeys.RemoveAt(0);
			}

            sessionStructure.ReceiverChains[(int)chainAndIndex.second()] = chain;
        }

		/// <summary>
		/// Advances the receiving chain of the given ratchet key to the given chain key.
		/// </summary>
		/// <param name="senderEphemeral">The ratchet key of the receiving chain.</param>
		/// <param name="chainKey">The next chain key of the receiving chain.</param>
		public void setReceiverChainKey(ECPublicKey senderEphemeral, ChainKey chainKey)
		{
			Pair<Chain, uint> chainAndIndex = getReceiverChain(senderEphemeral);
			Chain chain = chainAndIndex.first();

            Chain.Types.ChainKey chainKeyStructure = new Chain.Types.ChainKey
            {
                Key = ByteString.CopyFrom(chainKey.getKey()),
                Index = chainKey.getIndex()
            };

            chain.ChainKey = chainKeyStructure;

            sessionStructure.ReceiverChains[(int) chainAndIndex.second()] = chain;
        }

		/// <summary>
		/// Stores the local keys of a key exchange that was started but not completed yet. Part of the legacy key
		/// exchange message flow, which nothing in this library calls.
		/// </summary>
		/// <param name="sequence">The sequence number of the key exchange. This port does not write it into the
		/// session structure, so <see cref="getPendingKeyExchangeSequence"/> does not return it.</param>
		/// <param name="ourBaseKey">The local base key pair of the key exchange.</param>
		/// <param name="ourRatchetKey">The local ratchet key pair of the key exchange.</param>
		/// <param name="ourIdentityKey">The local identity key pair.</param>
		public void setPendingKeyExchange(uint sequence,
										  ECKeyPair ourBaseKey,
										  ECKeyPair ourRatchetKey,
										  IdentityKeyPair ourIdentityKey)
		{
            PendingKeyExchange structure = new PendingKeyExchange
            {
                LocalBaseKey = ByteString.CopyFrom(ourBaseKey.getPublicKey().serialize()),
                LocalBaseKeyPrivate = ByteString.CopyFrom(ourBaseKey.getPrivateKey().serialize()),
                LocalRatchetKey = ByteString.CopyFrom(ourRatchetKey.getPublicKey().serialize()),
                LocalRatchetKeyPrivate = ByteString.CopyFrom(ourRatchetKey.getPrivateKey().serialize()),
                LocalIdentityKey = ByteString.CopyFrom(ourIdentityKey.getPublicKey().serialize()),
                LocalIdentityKeyPrivate = ByteString.CopyFrom(ourIdentityKey.getPrivateKey().serialize())
            };

            this.sessionStructure.PendingKeyExchange = structure;
		}

		/// <summary>
		/// Gets the sequence number stored in the pending key exchange.
		/// </summary>
		/// <returns>The stored sequence number of the pending key exchange.</returns>
		public uint getPendingKeyExchangeSequence()
		{
			return sessionStructure.PendingKeyExchange.Sequence;
		}

		/// <summary>
		/// Gets the local base key pair of the pending key exchange.
		/// </summary>
		/// <returns>The local base key pair.</returns>
		/// <exception cref="InvalidKeyException">when the stored public key cannot be decoded.</exception>
		public ECKeyPair getPendingKeyExchangeBaseKey()
		{
			ECPublicKey publicKey = Curve.decodePoint(sessionStructure.PendingKeyExchange
																.LocalBaseKey.ToByteArray(), 0);

			ECPrivateKey privateKey = Curve.decodePrivatePoint(sessionStructure.PendingKeyExchange
																	   .LocalBaseKeyPrivate
																	   .ToByteArray());

			return new ECKeyPair(publicKey, privateKey);
		}

		/// <summary>
		/// Gets the local ratchet key pair of the pending key exchange.
		/// </summary>
		/// <returns>The local ratchet key pair.</returns>
		/// <exception cref="InvalidKeyException">when the stored public key cannot be decoded.</exception>
		public ECKeyPair getPendingKeyExchangeRatchetKey()
		{
			ECPublicKey publicKey = Curve.decodePoint(sessionStructure.PendingKeyExchange
																.LocalRatchetKey.ToByteArray(), 0);

			ECPrivateKey privateKey = Curve.decodePrivatePoint(sessionStructure.PendingKeyExchange
																	   .LocalRatchetKeyPrivate
																	   .ToByteArray());

			return new ECKeyPair(publicKey, privateKey);
		}

		/// <summary>
		/// Gets the local identity key pair stored in the pending key exchange.
		/// </summary>
		/// <returns>The local identity key pair.</returns>
		/// <exception cref="InvalidKeyException">when the stored public key cannot be decoded.</exception>
		public IdentityKeyPair getPendingKeyExchangeIdentityKey()
		{
			IdentityKey publicKey = new IdentityKey(sessionStructure.PendingKeyExchange
															.LocalIdentityKey.ToByteArray(), 0);

			ECPrivateKey privateKey = Curve.decodePrivatePoint(sessionStructure.PendingKeyExchange
																	   .LocalIdentityKeyPrivate
																	   .ToByteArray());

			return new IdentityKeyPair(publicKey, privateKey);
		}

		/// <summary>
		/// Checks whether a key exchange is pending in this session.
		/// </summary>
		/// <returns>true if a pending key exchange is stored, otherwise false.</returns>
		public bool hasPendingKeyExchange()
		{
			return sessionStructure.PendingKeyExchangeOneofCase == PendingKeyExchangeOneofOneofCase.PendingKeyExchange;
		}

		/// <summary>
		/// Remembers the pre key data of a session that was built from a <see cref="PreKeyBundle"/>. Until the remote
		/// party answers, every outgoing message is sent as a <see cref="libsignal.protocol.PreKeySignalMessage"/>
		/// carrying these values.
		/// </summary>
		/// <param name="preKeyId">The ID of the remote one-time pre key that was used, or no value if the bundle had
		/// none.</param>
		/// <param name="signedPreKeyId">The ID of the remote signed pre key that was used.</param>
		/// <param name="baseKey">The local public base key of the session.</param>
		public void setUnacknowledgedPreKeyMessage(May<uint> preKeyId, uint signedPreKeyId, ECPublicKey baseKey)
		{
            PendingPreKey pending = new PendingPreKey
            {
                SignedPreKeyId = (int) signedPreKeyId,
                BaseKey = ByteString.CopyFrom(baseKey.serialize())
            };

			if (preKeyId.HasValue)
			{
                pending.PreKeyId = preKeyId.ForceGetValue();
			}

            this.sessionStructure.PendingPreKey = pending;
		}

		/// <summary>
		/// Checks whether the remote party has not yet acknowledged this session, so that outgoing messages still have
		/// to be sent as <see cref="libsignal.protocol.PreKeySignalMessage"/>s.
		/// </summary>
		/// <returns>true if unacknowledged pre key data is stored, otherwise false.</returns>
		public bool hasUnacknowledgedPreKeyMessage()
		{
			return this.sessionStructure.PendingPreKeyOneofCase == PendingPreKeyOneofOneofCase.PendingPreKey;
		}

		/// <summary>
		/// Gets the stored pre key data of an unacknowledged session.
		/// </summary>
		/// <returns>The pre key ID, signed pre key ID and base key to send in a
		/// <see cref="libsignal.protocol.PreKeySignalMessage"/>.</returns>
		public UnacknowledgedPreKeyMessageItems getUnacknowledgedPreKeyMessageItems()
		{
			try
			{
				May<uint> preKeyId;

				if (sessionStructure.PendingPreKey.PreKeyIdOneofCase != PendingPreKey.PreKeyIdOneofOneofCase.None)
				{
					preKeyId = new May<uint>(sessionStructure.PendingPreKey.PreKeyId);
				}
				else
				{
					preKeyId = May<uint>.NoValue;
				}

				return
					new UnacknowledgedPreKeyMessageItems(preKeyId,
														 (uint)sessionStructure.PendingPreKey.SignedPreKeyId,
														 Curve.decodePoint(sessionStructure.PendingPreKey
																						   .BaseKey
																						   .ToByteArray(), 0));
			}
			catch (InvalidKeyException e)
			{
				throw new Exception(e.Message);
			}
		}

		/// <summary>
		/// Removes the stored pre key data, done once a message from the remote party was decrypted in this session.
		/// </summary>
		public void clearUnacknowledgedPreKeyMessage()
		{
            this.sessionStructure.PendingPreKey = null;
		}

		/// <summary>
		/// Sets the registration ID of the remote party.
		/// </summary>
		/// <param name="registrationId">The remote registration ID.</param>
		public void setRemoteRegistrationId(uint registrationId)
		{
            this.sessionStructure.RemoteRegistrationId = registrationId;
		}

		/// <summary>
		/// Gets the registration ID of the remote party.
		/// </summary>
		/// <returns>The remote registration ID.</returns>
		public uint getRemoteRegistrationId()
		{
			return this.sessionStructure.RemoteRegistrationId;
		}

		/// <summary>
		/// Sets the local registration ID, which is sent in pre key messages of this session.
		/// </summary>
		/// <param name="registrationId">The local registration ID.</param>
		public void setLocalRegistrationId(uint registrationId)
		{
            this.sessionStructure.LocalRegistrationId = registrationId;
		}

		/// <summary>
		/// Gets the local registration ID stored in this session.
		/// </summary>
		/// <returns>The local registration ID.</returns>
		public uint GetLocalRegistrationId()
		{
			return this.sessionStructure.LocalRegistrationId;
		}

		/// <summary>
		/// Serializes the session structure into its protobuf representation.
		/// </summary>
		/// <returns>The serialized session state.</returns>
		public byte[] serialize()
		{
			return sessionStructure.ToByteArray();
		}

		/// <summary>
		/// The pre key data of an unacknowledged session that every outgoing
		/// <see cref="libsignal.protocol.PreKeySignalMessage"/> carries until the remote party answers.
		/// </summary>
		public class UnacknowledgedPreKeyMessageItems
		{
			private readonly May<uint> preKeyId;
			private readonly uint signedPreKeyId;
			private readonly ECPublicKey baseKey;

			/// <summary>
			/// Initializes a new instance of the <see cref="UnacknowledgedPreKeyMessageItems"/> class.
			/// </summary>
			/// <param name="preKeyId">The ID of the remote one-time pre key that was used, or no value if none was
			/// used.</param>
			/// <param name="signedPreKeyId">The ID of the remote signed pre key that was used.</param>
			/// <param name="baseKey">The local public base key of the session.</param>
			public UnacknowledgedPreKeyMessageItems(May<uint> preKeyId,
													uint signedPreKeyId,
													ECPublicKey baseKey)
			{
				this.preKeyId = preKeyId;
				this.signedPreKeyId = signedPreKeyId;
				this.baseKey = baseKey;
			}


			/// <summary>
			/// Gets the ID of the remote one-time pre key that was used.
			/// </summary>
			/// <returns>The one-time pre key ID, or no value if none was used.</returns>
			public May<uint> getPreKeyId()
			{
				return preKeyId;
			}

			/// <summary>
			/// Gets the ID of the remote signed pre key that was used.
			/// </summary>
			/// <returns>The signed pre key ID.</returns>
			public uint getSignedPreKeyId()
			{
				return signedPreKeyId;
			}

			/// <summary>
			/// Gets the local public base key of the session.
			/// </summary>
			/// <returns>The base key.</returns>
			public ECPublicKey getBaseKey()
			{
				return baseKey;
			}
		}
	}
}
