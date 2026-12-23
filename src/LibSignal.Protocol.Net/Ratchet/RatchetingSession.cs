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

using libsignal.ecc;
using libsignal.kdf;
using libsignal.protocol;
using libsignal.state;
using libsignal.util;
using Strilanc.Value;
using System;
using System.IO;
using System.Text;

namespace libsignal.ratchet
{
    /// <summary>
    /// Initializes the state of a new session from the agreed keys: the X3DH style key agreement derives the
    /// first root key and chain key, which start the Double Ratchet.
    /// </summary>
    public class RatchetingSession
    {

        /// <summary>
        /// Initializes a session from symmetric parameters, where both parties contributed a base key and a
        /// ratchet key. The side whose base key sorts lower takes the role of Alice, the other side the role of
        /// Bob, and the initialization continues with the matching parameters, without one-time pre keys.
        /// </summary>
        /// <param name="sessionState">The session state to initialize.</param>
        /// <param name="parameters">The keys of both parties.</param>
        public static void initializeSession(SessionState sessionState,
                                             SymmetricSignalProtocolParameters parameters)
        {
            if (isAlice(parameters.getOurBaseKey().getPublicKey(), parameters.getTheirBaseKey()))
            {
                AliceSignalProtocolParameters.Builder aliceParameters = AliceSignalProtocolParameters.newBuilder();

                aliceParameters.setOurBaseKey(parameters.getOurBaseKey())
                               .setOurIdentityKey(parameters.getOurIdentityKey())
                               .setTheirRatchetKey(parameters.getTheirRatchetKey())
                               .setTheirIdentityKey(parameters.getTheirIdentityKey())
                               .setTheirSignedPreKey(parameters.getTheirBaseKey())
                               .setTheirOneTimePreKey(May<ECPublicKey>.NoValue);

                RatchetingSession.initializeSession(sessionState, aliceParameters.create());
            }
            else
            {
                BobSignalProtocolParameters.Builder bobParameters = BobSignalProtocolParameters.newBuilder();

                bobParameters.setOurIdentityKey(parameters.getOurIdentityKey())
                             .setOurRatchetKey(parameters.getOurRatchetKey())
                             .setOurSignedPreKey(parameters.getOurBaseKey())
                             .setOurOneTimePreKey(May<ECKeyPair>.NoValue)
                             .setTheirBaseKey(parameters.getTheirBaseKey())
                             .setTheirIdentityKey(parameters.getTheirIdentityKey());

                RatchetingSession.initializeSession(sessionState, bobParameters.create());
            }
        }

        /// <summary>
        /// Initializes a session as Alice, the party that starts the session from Bob's pre key bundle. The
        /// master secret is calculated from the agreements DH(our identity key, their signed pre key),
        /// DH(our base key, their identity key), DH(our base key, their signed pre key) and, if present,
        /// DH(our base key, their one-time pre key). A new sending ratchet key is generated, Bob's ratchet key
        /// becomes the first receiving chain and a first ratchet step creates the sending chain. The session
        /// version is set to <see cref="CiphertextMessage.CURRENT_VERSION"/>.
        /// </summary>
        /// <param name="sessionState">The session state to initialize.</param>
        /// <param name="parameters">Our identity and base keys and Bob's identity, signed pre key, optional
        /// one-time pre key and ratchet key.</param>
        public static void initializeSession(SessionState sessionState, AliceSignalProtocolParameters parameters)

        {
            try
            {
                sessionState.setSessionVersion(CiphertextMessage.CURRENT_VERSION);
                sessionState.setRemoteIdentityKey(parameters.getTheirIdentityKey());
                sessionState.setLocalIdentityKey(parameters.getOurIdentityKey().getPublicKey());

                ECKeyPair sendingRatchetKey = Curve.generateKeyPair();
                MemoryStream secrets = new MemoryStream();

                byte[] discontinuityBytes = getDiscontinuityBytes();
                secrets.Write(discontinuityBytes, 0, discontinuityBytes.Length);

                byte[] agree1 = Curve.calculateAgreement(parameters.getTheirSignedPreKey(),
                                                       parameters.getOurIdentityKey().getPrivateKey());
                byte[] agree2 = Curve.calculateAgreement(parameters.getTheirIdentityKey().getPublicKey(),
                                                        parameters.getOurBaseKey().getPrivateKey());
                byte[] agree3 = Curve.calculateAgreement(parameters.getTheirSignedPreKey(),
                                                       parameters.getOurBaseKey().getPrivateKey());

                secrets.Write(agree1, 0, agree1.Length);
                secrets.Write(agree2, 0, agree2.Length);
                secrets.Write(agree3, 0, agree3.Length);


                if (parameters.getTheirOneTimePreKey().HasValue)
                {
                    byte[] otAgree = Curve.calculateAgreement(parameters.getTheirOneTimePreKey().ForceGetValue(),
                                                           parameters.getOurBaseKey().getPrivateKey());
                    secrets.Write(otAgree, 0, otAgree.Length);
                }

                DerivedKeys derivedKeys = calculateDerivedKeys(secrets.ToArray());
                Pair<RootKey, ChainKey> sendingChain = derivedKeys.getRootKey().createChain(parameters.getTheirRatchetKey(), sendingRatchetKey);

                sessionState.addReceiverChain(parameters.getTheirRatchetKey(), derivedKeys.getChainKey());
                sessionState.setSenderChain(sendingRatchetKey, sendingChain.second());
                sessionState.setRootKey(sendingChain.first());
            }
            catch (IOException e)
            {
                throw new Exception(e.Message);
            }
        }

        /// <summary>
        /// Initializes a session as Bob, the party whose pre key bundle Alice used. The master secret is
        /// calculated from the same agreements as on Alice's side, from Bob's perspective: DH(our signed pre key,
        /// their identity key), DH(our identity key, their base key), DH(our signed pre key, their base key) and,
        /// if used, DH(our one-time pre key, their base key). Our ratchet key starts the sending chain. The
        /// session version is set to <see cref="CiphertextMessage.CURRENT_VERSION"/>.
        /// </summary>
        /// <param name="sessionState">The session state to initialize.</param>
        /// <param name="parameters">Our identity, signed pre key, optional one-time pre key and ratchet key and
        /// Alice's identity and base keys.</param>
        public static void initializeSession(SessionState sessionState,
                                             BobSignalProtocolParameters parameters)
        {

            try
            {
                sessionState.setSessionVersion(CiphertextMessage.CURRENT_VERSION);
                sessionState.setRemoteIdentityKey(parameters.getTheirIdentityKey());
                sessionState.setLocalIdentityKey(parameters.getOurIdentityKey().getPublicKey());

                MemoryStream secrets = new MemoryStream();

                byte[] discontinuityBytes = getDiscontinuityBytes();
                secrets.Write(discontinuityBytes, 0, discontinuityBytes.Length);

                byte[] agree1 = Curve.calculateAgreement(parameters.getTheirIdentityKey().getPublicKey(),
                                                       parameters.getOurSignedPreKey().getPrivateKey());
                byte[] agree2 = Curve.calculateAgreement(parameters.getTheirBaseKey(),
                                                       parameters.getOurIdentityKey().getPrivateKey());
                byte[] agree3 = Curve.calculateAgreement(parameters.getTheirBaseKey(),
                                                       parameters.getOurSignedPreKey().getPrivateKey());
                secrets.Write(agree1, 0, agree1.Length);
                secrets.Write(agree2, 0, agree2.Length);
                secrets.Write(agree3, 0, agree3.Length);

                if (parameters.getOurOneTimePreKey().HasValue)
                {
                    byte[] otAgree = Curve.calculateAgreement(parameters.getTheirBaseKey(),
                                                           parameters.getOurOneTimePreKey().ForceGetValue().getPrivateKey());
                    secrets.Write(otAgree, 0, otAgree.Length);
                }

                DerivedKeys derivedKeys = calculateDerivedKeys(secrets.ToArray());

                sessionState.setSenderChain(parameters.getOurRatchetKey(), derivedKeys.getChainKey());
                sessionState.setRootKey(derivedKeys.getRootKey());
            }
            catch (IOException e)
            {
                throw new Exception(e.Message);
            }
        }

        private static byte[] getDiscontinuityBytes()
        {
            byte[] discontinuity = new byte[32];
            //Arrays.fill(discontinuity, (byte)0xFF);
            for (int i = 0; i < discontinuity.Length; i++)
            {
                discontinuity[i] = 0xFF;
            }
            return discontinuity;
        }

        private static DerivedKeys calculateDerivedKeys(byte[] masterSecret)
        {
            HKDF kdf = new HKDFv3();
            byte[] derivedSecretBytes = kdf.deriveSecrets(masterSecret, Encoding.UTF8.GetBytes("WhisperText"), 64);
            byte[][] derivedSecrets = ByteUtil.split(derivedSecretBytes, 32, 32);

            return new DerivedKeys(new RootKey(kdf, derivedSecrets[0]),
                                   new ChainKey(kdf, derivedSecrets[1], 0));
        }

        private static bool isAlice(ECPublicKey ourKey, ECPublicKey theirKey)
        {
            return ourKey.CompareTo(theirKey) < 0;
        }

        /// <summary>
        /// The first root key and chain key of a session, derived from the master secret with HKDF and the info
        /// string "WhisperText".
        /// </summary>
        public class DerivedKeys
        {
            private readonly RootKey rootKey;
            private readonly ChainKey chainKey;

            internal DerivedKeys(RootKey rootKey, ChainKey chainKey)
            {
                this.rootKey = rootKey;
                this.chainKey = chainKey;
            }

            /// <summary>
            /// Gets the first root key of the session.
            /// </summary>
            /// <returns>The root key.</returns>
            public RootKey getRootKey()
            {
                return rootKey;
            }

            /// <summary>
            /// Gets the first chain key of the session.
            /// </summary>
            /// <returns>The chain key, which starts at index 0.</returns>
            public ChainKey getChainKey()
            {
                return chainKey;
            }
        }
    }
}
