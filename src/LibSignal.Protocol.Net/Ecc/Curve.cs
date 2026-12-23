/* 
 * Copyright (C) 2017 smndtrl, langboost, golf1052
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

namespace libsignal.ecc
{
    /// <summary>
    /// Entry point for the elliptic curve operations of the Signal protocol: Curve25519 key generation, key
    /// decoding, X25519 key agreement, XEdDSA signatures and VRF signatures.
    /// </summary>
    public class Curve
    {
        /// <summary>
        /// The key type byte of a Curve25519 (DJB) key. It prefixes every serialized public key.
        /// </summary>
        public const int DJB_TYPE = 0x05;

        /// <summary>
        /// Gets a value indicating whether the Curve25519 implementation in use is a native one.
        /// </summary>
        /// <returns><c>true</c> if the underlying Curve25519 provider is native, otherwise <c>false</c>.</returns>
        public static bool isNative()
        {
            return Curve25519.getInstance(Curve25519ProviderType.BEST).isNative();
        }

        /// <summary>
        /// Generates a new random Curve25519 key pair.
        /// </summary>
        /// <returns>The new key pair.</returns>
        public static ECKeyPair generateKeyPair()
        {
            Curve25519KeyPair keyPair = Curve25519.getInstance(Curve25519ProviderType.BEST).generateKeyPair();

            return new ECKeyPair(new DjbECPublicKey(keyPair.getPublicKey()),
                                 new DjbECPrivateKey(keyPair.getPrivateKey()));
        }

        /// <summary>
        /// Decodes a serialized public key: a key type byte followed by the key. Only the
        /// <see cref="DJB_TYPE"/> type with a 32 byte Curve25519 key is supported.
        /// </summary>
        /// <param name="bytes">The buffer that contains the serialized public key.</param>
        /// <param name="offset">The offset of the key type byte in <paramref name="bytes"/>.</param>
        /// <returns>The decoded public key.</returns>
        /// <exception cref="InvalidKeyException">Thrown when the buffer is <c>null</c> or too short, or the key type
        /// is unknown.</exception>
        public static ECPublicKey decodePoint(byte[] bytes, int offset)
        {
            if (bytes == null || bytes.Length - offset < 1)
            {
                throw new InvalidKeyException("No key type identifier");
            }
            int type = bytes[offset] & 0xFF;

            switch (type)
            {
                case Curve.DJB_TYPE:
                    if (bytes.Length - offset < 33)
                    {
                        throw new InvalidKeyException("Bad key length: " + bytes.Length);
                    }

                    byte[] keyBytes = new byte[32];
                    System.Buffer.BlockCopy(bytes, offset + 1, keyBytes, 0, keyBytes.Length);
                    return new DjbECPublicKey(keyBytes);
                default:
                    throw new InvalidKeyException("Bad key type: " + type);
            }
        }

        /// <summary>
        /// Wraps a serialized 32 byte Curve25519 private key. The bytes are not validated.
        /// </summary>
        /// <param name="bytes">The serialized private key, without a key type byte.</param>
        /// <returns>The private key.</returns>
        public static ECPrivateKey decodePrivatePoint(byte[] bytes)
        {
            return new DjbECPrivateKey(bytes);
        }

        /// <summary>
        /// Calculates the X25519 (ECDH) shared secret between a public key and a private key.
        /// </summary>
        /// <param name="publicKey">The public key, usually the one of the remote party.</param>
        /// <param name="privateKey">The private key, usually our own.</param>
        /// <returns>The 32 byte shared secret.</returns>
        /// <exception cref="InvalidKeyException">Thrown when a key is <c>null</c>, the key types differ or the key
        /// type is unknown.</exception>
        public static byte[] calculateAgreement(ECPublicKey publicKey, ECPrivateKey privateKey)
        {
            if (publicKey == null)
            {
                throw new InvalidKeyException("public value is null");
            }

            if (privateKey == null)
            {
                throw new InvalidKeyException("private value is null");
            }

            if (publicKey.getType() != privateKey.getType())
            {
                throw new InvalidKeyException("Public and private keys must be of the same type!");
            }

            if (publicKey.getType() == DJB_TYPE)
            {
                return Curve25519.getInstance(Curve25519ProviderType.BEST)
                                 .calculateAgreement(((DjbECPublicKey)publicKey).getPublicKey(),
                                                     ((DjbECPrivateKey)privateKey).getPrivateKey());
            }
            else
            {
                throw new InvalidKeyException("Unknown type: " + publicKey.getType());
            }
        }

        /// <summary>
        /// Verifies an XEdDSA signature that was calculated with <see cref="calculateSignature"/>.
        /// </summary>
        /// <param name="signingKey">The public key of the signer.</param>
        /// <param name="message">The signed message.</param>
        /// <param name="signature">The 64 byte signature to verify.</param>
        /// <returns><c>true</c> if the signature is valid for the message and key, otherwise <c>false</c>.</returns>
        /// <exception cref="InvalidKeyException">Thrown when an argument is <c>null</c> or the key type is
        /// unknown.</exception>
        public static bool verifySignature(ECPublicKey signingKey, byte[] message, byte[] signature)
        {
            if (signingKey == null || message == null || signature == null)
            {
                throw new InvalidKeyException("Values must not be null");
            }

            if (signingKey.getType() == DJB_TYPE)
            {
                return Curve25519.getInstance(Curve25519ProviderType.BEST)
                                 .verifySignature(((DjbECPublicKey)signingKey).getPublicKey(), message, signature);
            }
            else
            {
                throw new InvalidKeyException("Unknown type: " + signingKey.getType());
            }
        }

        /// <summary>
        /// Calculates an XEdDSA signature over a message with a Curve25519 private key, for example the signature
        /// of a signed pre key.
        /// </summary>
        /// <param name="signingKey">The private key to sign with.</param>
        /// <param name="message">The message to sign.</param>
        /// <returns>The 64 byte signature.</returns>
        /// <exception cref="InvalidKeyException">Thrown when an argument is <c>null</c> or the key type is
        /// unknown.</exception>
        public static byte[] calculateSignature(ECPrivateKey signingKey, byte[] message)
        {
            if (signingKey == null || message == null)
            {
                throw new InvalidKeyException("Values must not be null");
            }

            if (signingKey.getType() == DJB_TYPE)
            {
                return Curve25519.getInstance(Curve25519ProviderType.BEST)
                                 .calculateSignature(((DjbECPrivateKey)signingKey).getPrivateKey(), message);
            }
            else
            {
                throw new InvalidKeyException("Unknown type: " + signingKey.getType());
            }
        }

        /// <summary>
        /// Calculates a VRF (verifiable random function) signature over a message, as used for the device
        /// consistency messages.
        /// </summary>
        /// <param name="signingKey">The private key to sign with.</param>
        /// <param name="message">The message to sign.</param>
        /// <returns>The VRF signature.</returns>
        /// <exception cref="InvalidKeyException">Thrown when an argument is <c>null</c> or the key type is
        /// unknown.</exception>
        public static byte[] calculateVrfSignature(ECPrivateKey signingKey, byte[] message)
        {
            if (signingKey == null || message == null)
            {
                throw new InvalidKeyException("Values must not be null");
            }

            if (signingKey.getType() == DJB_TYPE)
            {
                return Curve25519.getInstance(Curve25519ProviderType.BEST)
                    .calculateVrfSignature(((DjbECPrivateKey)signingKey).getPrivateKey(), message);
            }
            else
            {
                throw new InvalidKeyException("Unknown type: " + signingKey.getType());
            }
        }

        /// <summary>
        /// Verifies a VRF signature that was calculated with <see cref="calculateVrfSignature"/> and returns the
        /// VRF output.
        /// </summary>
        /// <param name="signingKey">The public key of the signer.</param>
        /// <param name="message">The signed message.</param>
        /// <param name="signature">The VRF signature to verify.</param>
        /// <returns>The VRF output of the valid signature.</returns>
        /// <exception cref="InvalidKeyException">Thrown when an argument is <c>null</c> or the key type is
        /// unknown.</exception>
        /// <exception cref="org.whispersystems.curve25519.VrfSignatureVerificationFailedException">Thrown when the
        /// signature is not valid for the message and key.</exception>
        public static byte[] verifyVrfSignature(ECPublicKey signingKey, byte[] message, byte[] signature)
        {
            if (signingKey == null || message == null || signature == null)
            {
                throw new InvalidKeyException("Values must not be null");
            }

            if (signingKey.getType() == DJB_TYPE)
            {
                return Curve25519.getInstance(Curve25519ProviderType.BEST)
                    .verifyVrfSignature(((DjbECPublicKey)signingKey).getPublicKey(), message, signature);
            }
            else
            {
                throw new InvalidKeyException("Unknown type: " + signingKey.getType());
            }
        }
    }
}
