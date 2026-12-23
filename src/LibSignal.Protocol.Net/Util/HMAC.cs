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
using System.Collections.Generic;
using System.Security.Cryptography;
namespace libsignal.util
{
    /// <summary>
    /// Message authentication helpers.
    /// </summary>
    public class Sign
    {
        /// <summary>
        /// Computes the HMAC-SHA256 of the message, the MAC and key derivation primitive of the Signal protocol.
        /// </summary>
        /// <param name="key">The HMAC key.</param>
        /// <param name="message">The data to authenticate.</param>
        /// <returns>The 32 byte HMAC-SHA256 value.</returns>
        public static byte[] sha256sum(byte[] key, byte[] message)
        {
            using (var mac = new HMACSHA256(key))
            {
                return mac.ComputeHash(message);
            }
        }
    }

    /// <summary>
    /// Encryption helpers
    /// </summary>
    public class Encrypt
    {
        /// <summary>
        /// Encrypts the message with AES in CBC mode and PKCS#7 padding (PKCS5Padding in Java terms). The AES key
        /// size follows the length of the key, the Signal protocol passes 32 byte keys, so this is AES-256.
        /// </summary>
        /// <param name="message">The plaintext.</param>
        /// <param name="key">The AES key, 16, 24 or 32 bytes.</param>
        /// <param name="iv">The 16 byte initialization vector.</param>
        /// <returns>The ciphertext.</returns>
        /// <exception cref="CryptographicException">if the key or the IV has an invalid size.</exception>
        public static byte[] aesCbcPkcs5(byte[] message, byte[] key, byte[] iv)
        {
            using (var aes = Aes.Create())
            {
                aes.Padding = PaddingMode.PKCS7;
                aes.BlockSize = 128;
                aes.Key = key;
                aes.IV = iv;
                using (var encrypt = aes.CreateEncryptor())
                {
                    return encrypt.TransformFinalBlock(message, 0, message.Length);
                }
            }
        }
    }

    /// <summary>
    /// Decryption helpers
    /// </summary>
    public class Decrypt
    {
        /// <summary>
        /// Decrypts a message that was encrypted with AES in CBC mode and PKCS#7 padding (PKCS5Padding in Java
        /// terms). The AES key size follows the length of the key, the Signal protocol passes 32 byte keys, so this
        /// is AES-256.
        /// </summary>
        /// <param name="message">The ciphertext.</param>
        /// <param name="key">The AES key, 16, 24 or 32 bytes.</param>
        /// <param name="iv">The 16 byte initialization vector.</param>
        /// <returns>The plaintext with the padding removed.</returns>
        /// <exception cref="Exception">if the ciphertext length is not a multiple of the 16 byte block size.</exception>
        /// <exception cref="CryptographicException">if the key or the IV has an invalid size or the padding is
        /// invalid.</exception>
        public static byte[] aesCbcPkcs5(byte[] message, byte[] key, byte[] iv)
        {
            using (var aes = Aes.Create())
            {
                aes.Padding = PaddingMode.PKCS7;
                aes.BlockSize = 128;
                aes.Key = key;
                aes.IV = iv;
                if (message.Length % (aes.BlockSize/8) != 0) throw new Exception("Invalid ciphertext length");
                using (var decrypt = aes.CreateDecryptor())
                {
                    return decrypt.TransformFinalBlock(message, 0, message.Length);
                }
            }
        }
    }

    /// <summary>
    /// Miscellaneous helpers carried over from the upstream port.
    /// </summary>
    public static class CryptoHelper
    {
        /// <summary>
        /// Shuffles the list in place with the Fisher-Yates algorithm. The randomness comes from
        /// <see cref="Random"/>, which is not cryptographically secure. The library itself does not use this method.
        /// </summary>
        /// <typeparam name="T">The type of the list elements.</typeparam>
        /// <param name="list">The list to shuffle.</param>
        public static void Shuffle<T>(this IList<T> list)
        {
            Random rng = new Random();
            int n = list.Count;
            while (n > 1)
            {
                n--;
                int k = rng.Next(n + 1);
                T value = list[k];
                list[k] = list[n];
                list[n] = value;
            }
        }
    }
}
