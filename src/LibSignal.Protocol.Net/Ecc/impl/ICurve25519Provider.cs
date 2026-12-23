/* 
 * Copyright (C) 2017 langboost, golf1052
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
 
 namespace libsignal.ecc.impl
{
	/// <summary>
	/// If you want to expose an implementation of Curve25519 to this class library,
	/// implement this interface.
	/// </summary>
	public interface ICurve25519Provider
	{
		/// <summary>
		/// Calculates the X25519 (ECDH) shared secret between our private key and the public key of the remote
		/// party.
		/// </summary>
		/// <param name="ourPrivate">Our 32 byte Curve25519 private key.</param>
		/// <param name="theirPublic">The 32 byte Curve25519 public key of the remote party.</param>
		/// <returns>The 32 byte shared secret.</returns>
		byte[] calculateAgreement(byte[] ourPrivate, byte[] theirPublic);
		/// <summary>
		/// Calculates an XEdDSA signature over a message.
		/// </summary>
		/// <param name="random">64 bytes of secure random data for the signature nonce.</param>
		/// <param name="privateKey">The 32 byte Curve25519 private key to sign with.</param>
		/// <param name="message">The message to sign.</param>
		/// <returns>The 64 byte signature.</returns>
		byte[] calculateSignature(byte[] random, byte[] privateKey, byte[] message);
		/// <summary>
		/// Turns 32 bytes of secure random data into a Curve25519 private key.
		/// </summary>
		/// <param name="random">32 bytes of secure random data.</param>
		/// <returns>The 32 byte Curve25519 private key.</returns>
		byte[] generatePrivateKey(byte[] random);
		/// <summary>
		/// Calculates the Curve25519 public key that belongs to a private key.
		/// </summary>
		/// <param name="privateKey">The 32 byte Curve25519 private key.</param>
		/// <returns>The 32 byte Curve25519 public key.</returns>
		byte[] generatePublicKey(byte[] privateKey);
		/// <summary>
		/// Gets a value indicating whether this provider is backed by a native implementation.
		/// </summary>
		/// <returns><c>true</c> for a native implementation, otherwise <c>false</c>.</returns>
		bool isNative();
		/// <summary>
		/// Verifies an XEdDSA signature over a message.
		/// </summary>
		/// <param name="publicKey">The 32 byte Curve25519 public key of the signer.</param>
		/// <param name="message">The signed message.</param>
		/// <param name="signature">The 64 byte signature to verify.</param>
		/// <returns><c>true</c> if the signature is valid, otherwise <c>false</c>.</returns>
		bool verifySignature(byte[] publicKey, byte[] message, byte[] signature);
        /// <summary>
        /// Calculates a VRF (verifiable random function) signature over a message.
        /// </summary>
        /// <param name="privateKey">The 32 byte Curve25519 private key to sign with.</param>
        /// <param name="message">The message to sign.</param>
        /// <returns>The VRF signature.</returns>
        byte[] calculateVrfSignature(byte[] privateKey, byte[] message);
        /// <summary>
        /// Verifies a VRF signature over a message and returns the VRF output.
        /// </summary>
        /// <param name="publicKey">The 32 byte Curve25519 public key of the signer.</param>
        /// <param name="message">The signed message.</param>
        /// <param name="signature">The VRF signature to verify.</param>
        /// <returns>The VRF output of the valid signature.</returns>
        /// <exception cref="org.whispersystems.curve25519.VrfSignatureVerificationFailedException">Thrown when
        /// the signature is not valid.</exception>
        byte[] verifyVrfSignature(byte[] publicKey, byte[] message, byte[] signature);
	}
}