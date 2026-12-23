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

namespace libsignal.util
{
    /// <summary>
    /// Byte array helpers: constant time comparison, concatenation, splitting and the big endian and little endian
    /// integer encodings used by the Signal wire formats.
    /// </summary>
    public class ByteUtil
    {
        /// <summary>
        /// This is a timing attack resistant implementation of MessageDigest.isEqual(). According to
        /// https://codahale.com/a-lesson-in-timing-attacks/ , this helper method in the Java
        /// environment is vulnerable to timing attacks.
        /// </summary>
        /// <param name="first">The first byte array.</param>
        /// <param name="second">The second byte array.</param>
        /// <returns><c>true</c> if both arrays have the same length and content, otherwise <c>false</c>. Arrays of
        /// different length are rejected immediately, only the content comparison runs in constant time.</returns>
        public static bool isEqual(byte[] first, byte[] second)
        {
            if (first.Length != second.Length)
            {
                return false;
            }

            int result = 0;
            for (int i = 0; i < first.Length; i++)
            {
                result |= first[i] ^ second[i];
            }
            return result == 0;
        }

        /// <summary>
        /// Concatenates the given byte arrays in order.
        /// </summary>
        /// <param name="elements">The byte arrays to concatenate.</param>
        /// <returns>A new array holding all elements one after another.</returns>
        public static byte[] combine(params byte[][] elements)
        {
            try
            {
                MemoryStream baos = new MemoryStream();

                foreach (byte[] element in elements)
                {
                    baos.Write(element, 0, element.Length);
                }

                return baos.ToArray();
            }
            catch (IOException e)
            {
                throw new Exception(e.Message);
            }
        }

        /// <summary>
        /// Splits the start of the input into two consecutive parts, for example derived key material into its
        /// individual keys.
        /// </summary>
        /// <param name="input">The input bytes.</param>
        /// <param name="firstLength">The length of the first part.</param>
        /// <param name="secondLength">The length of the second part.</param>
        /// <returns>An array with the two parts, as copies.</returns>
        /// <exception cref="ArgumentException">if the input is shorter than both lengths together.</exception>
        public static byte[][] split(byte[] input, int firstLength, int secondLength)
        {
            byte[][] parts = new byte[2][];

            parts[0] = new byte[firstLength];
            Buffer.BlockCopy(input, 0, parts[0], 0, firstLength);

            parts[1] = new byte[secondLength];
            Buffer.BlockCopy(input, firstLength, parts[1], 0, secondLength);

            return parts;
        }

        /// <summary>
        /// Splits the start of the input into three consecutive parts, for example derived key material into
        /// cipher key, MAC key and IV.
        /// </summary>
        /// <param name="input">The input bytes.</param>
        /// <param name="firstLength">The length of the first part.</param>
        /// <param name="secondLength">The length of the second part.</param>
        /// <param name="thirdLength">The length of the third part.</param>
        /// <returns>An array with the three parts, as copies.</returns>
        /// <exception cref="Exception">if the input is <c>null</c>, a length is negative or the input is shorter
        /// than all lengths together.</exception>
        public static byte[][] split(byte[] input, int firstLength, int secondLength, int thirdLength)
        {
            if (input == null || firstLength < 0 || secondLength < 0 || thirdLength < 0 ||
                input.Length < firstLength + secondLength + thirdLength)
            {
                throw new Exception("Input too small: " + (input == null ? null : string.Join(",", input)));
            }

            byte[][] parts = new byte[3][];

            parts[0] = new byte[firstLength];
            Buffer.BlockCopy(input, 0, parts[0], 0, firstLength);

            parts[1] = new byte[secondLength];
            Buffer.BlockCopy(input, firstLength, parts[1], 0, secondLength);

            parts[2] = new byte[thirdLength];
            Buffer.BlockCopy(input, firstLength + secondLength, parts[2], 0, thirdLength);

            return parts;
        }

        /// <summary>
        /// Copies the first <paramref name="length"/> bytes of the input into a new array.
        /// </summary>
        /// <param name="input">The input bytes.</param>
        /// <param name="length">The number of bytes to keep.</param>
        /// <returns>A new array with the first <paramref name="length"/> bytes.</returns>
        public static byte[] trim(byte[] input, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(input, 0, result, 0, result.Length);

            return result;
        }

        /// <summary>
        /// Creates a copy of the input.
        /// </summary>
        /// <param name="input">The input bytes.</param>
        /// <returns>A new array with the same content.</returns>
        public static byte[] copyFrom(byte[] input)
        {
            byte[] output = new byte[input.Length];
            Buffer.BlockCopy(input, 0, output, 0, output.Length);

            return output;
        }

        /// <summary>
        /// Packs two 4 bit values into one byte, the high value into the upper and the low value into the lower
        /// four bits. The Signal message formats use this for their version byte.
        /// </summary>
        /// <param name="highValue">The value for the upper four bits, 0 to 15.</param>
        /// <param name="lowValue">The value for the lower four bits, 0 to 15.</param>
        /// <returns>The packed byte.</returns>
        public static byte intsToByteHighAndLow(int highValue, int lowValue)
        {
            return (byte)((highValue << 4 | lowValue) & 0xFF);
        }

        /// <summary>
        /// Gets the upper four bits of a byte, for example the message version of a version byte.
        /// </summary>
        /// <param name="value">The byte.</param>
        /// <returns>The upper four bits as a value from 0 to 15.</returns>
        public static int highBitsToInt(byte value)
        {
            return (value & 0xFF) >> 4;
        }

        /// <summary>
        /// Gets the lower four bits of a byte.
        /// </summary>
        /// <param name="value">The byte.</param>
        /// <returns>The lower four bits as a value from 0 to 15.</returns>
        public static int lowBitsToInt(byte value)
        {
            return (value & 0xF);
        }

        /// <summary>
        /// Gets the upper half of a 24 bit (medium) value, the value shifted right by 12 bits.
        /// </summary>
        /// <param name="value">The 24 bit value.</param>
        /// <returns>The upper 12 bits.</returns>
        public static int highBitsToMedium(int value)
        {
            return (value >> 12);
        }

        /// <summary>
        /// Gets the lower half of a 24 bit (medium) value, its lower 12 bits.
        /// </summary>
        /// <param name="value">The 24 bit value.</param>
        /// <returns>The lower 12 bits.</returns>
        public static int lowBitsToMedium(int value)
        {
            return (value & 0xFFF);
        }

        /// <summary>
        /// Encodes the lower 16 bits of a value as 2 bytes in big endian order.
        /// </summary>
        /// <param name="value">The value to encode.</param>
        /// <returns>A new 2 byte array.</returns>
        public static byte[] shortToByteArray(int value)
        {
            byte[] bytes = new byte[2];
            shortToByteArray(bytes, 0, value);
            return bytes;
        }

        /// <summary>
        /// Writes the lower 16 bits of a value as 2 bytes in big endian order into an existing array.
        /// </summary>
        /// <param name="bytes">The target array.</param>
        /// <param name="offset">The position of the first byte to write.</param>
        /// <param name="value">The value to encode.</param>
        /// <returns>The number of bytes written, always 2.</returns>
        public static int shortToByteArray(byte[] bytes, int offset, int value)
        {
            bytes[offset + 1] = (byte)value;
            bytes[offset] = (byte)(value >> 8);
            return 2;
        }

        /// <summary>
        /// Writes the lower 16 bits of a value as 2 bytes in little endian order into an existing array.
        /// </summary>
        /// <param name="bytes">The target array.</param>
        /// <param name="offset">The position of the first byte to write.</param>
        /// <param name="value">The value to encode.</param>
        /// <returns>The number of bytes written, always 2.</returns>
        public static int shortToLittleEndianByteArray(byte[] bytes, int offset, int value)
        {
            bytes[offset] = (byte)value;
            bytes[offset + 1] = (byte)(value >> 8);
            return 2;
        }

        /// <summary>
        /// Encodes the lower 24 bits of a value as 3 bytes in big endian order.
        /// </summary>
        /// <param name="value">The value to encode.</param>
        /// <returns>A new 3 byte array.</returns>
        public static byte[] mediumToByteArray(int value)
        {
            byte[] bytes = new byte[3];
            mediumToByteArray(bytes, 0, value);
            return bytes;
        }

        /// <summary>
        /// Writes the lower 24 bits of a value as 3 bytes in big endian order into an existing array.
        /// </summary>
        /// <param name="bytes">The target array.</param>
        /// <param name="offset">The position of the first byte to write.</param>
        /// <param name="value">The value to encode.</param>
        /// <returns>The number of bytes written, always 3.</returns>
        public static int mediumToByteArray(byte[] bytes, int offset, int value)
        {
            bytes[offset + 2] = (byte)value;
            bytes[offset + 1] = (byte)(value >> 8);
            bytes[offset] = (byte)(value >> 16);
            return 3;
        }

        /// <summary>
        /// Encodes a 32 bit value as 4 bytes in big endian order.
        /// </summary>
        /// <param name="value">The value to encode.</param>
        /// <returns>A new 4 byte array.</returns>
        public static byte[] intToByteArray(int value)
        {
            byte[] bytes = new byte[4];
            intToByteArray(bytes, 0, value);
            return bytes;
        }

        /// <summary>
        /// Writes a 32 bit value as 4 bytes in big endian order into an existing array.
        /// </summary>
        /// <param name="bytes">The target array.</param>
        /// <param name="offset">The position of the first byte to write.</param>
        /// <param name="value">The value to encode.</param>
        /// <returns>The number of bytes written, always 4.</returns>
        public static int intToByteArray(byte[] bytes, int offset, int value)
        {
            bytes[offset + 3] = (byte)value;
            bytes[offset + 2] = (byte)(value >> 8);
            bytes[offset + 1] = (byte)(value >> 16);
            bytes[offset] = (byte)(value >> 24);
            return 4;
        }

        /// <summary>
        /// Writes a 32 bit value as 4 bytes in little endian order into an existing array.
        /// </summary>
        /// <param name="bytes">The target array.</param>
        /// <param name="offset">The position of the first byte to write.</param>
        /// <param name="value">The value to encode.</param>
        /// <returns>The number of bytes written, always 4.</returns>
        public static int intToLittleEndianByteArray(byte[] bytes, int offset, int value)
        {
            bytes[offset] = (byte)value;
            bytes[offset + 1] = (byte)(value >> 8);
            bytes[offset + 2] = (byte)(value >> 16);
            bytes[offset + 3] = (byte)(value >> 24);
            return 4;
        }

        /// <summary>
        /// Encodes a 64 bit value as 8 bytes in big endian order.
        /// </summary>
        /// <param name="l">The value to encode.</param>
        /// <returns>A new 8 byte array.</returns>
        public static byte[] longToByteArray(long l)
        {
            byte[] bytes = new byte[8];
            longToByteArray(bytes, 0, l);
            return bytes;
        }

        /// <summary>
        /// Writes a 64 bit value as 8 bytes in big endian order into an existing array.
        /// </summary>
        /// <param name="bytes">The target array.</param>
        /// <param name="offset">The position of the first byte to write.</param>
        /// <param name="value">The value to encode.</param>
        /// <returns>The number of bytes written, always 8.</returns>
        public static int longToByteArray(byte[] bytes, int offset, long value)
        {
            bytes[offset + 7] = (byte)value;
            bytes[offset + 6] = (byte)(value >> 8);
            bytes[offset + 5] = (byte)(value >> 16);
            bytes[offset + 4] = (byte)(value >> 24);
            bytes[offset + 3] = (byte)(value >> 32);
            bytes[offset + 2] = (byte)(value >> 40);
            bytes[offset + 1] = (byte)(value >> 48);
            bytes[offset] = (byte)(value >> 56);
            return 8;
        }

        /// <summary>
        /// Writes the lower 32 bits of a 64 bit value as 4 bytes in big endian order into an existing array.
        /// </summary>
        /// <param name="bytes">The target array.</param>
        /// <param name="offset">The position of the first byte to write.</param>
        /// <param name="value">The value to encode.</param>
        /// <returns>The number of bytes written, always 4.</returns>
        public static int longTo4ByteArray(byte[] bytes, int offset, long value)
        {
            bytes[offset + 3] = (byte)value;
            bytes[offset + 2] = (byte)(value >> 8);
            bytes[offset + 1] = (byte)(value >> 16);
            bytes[offset + 0] = (byte)(value >> 24);
            return 4;
        }

        /// <summary>
        /// Decodes the first 2 bytes of the array as an unsigned 16 bit big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <returns>The decoded value, 0 to 65535.</returns>
        public static int byteArrayToShort(byte[] bytes)
        {
            return byteArrayToShort(bytes, 0);
        }

        /// <summary>
        /// Decodes 2 bytes at the given offset as an unsigned 16 bit big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <param name="offset">The position of the first byte.</param>
        /// <returns>The decoded value, 0 to 65535.</returns>
        public static int byteArrayToShort(byte[] bytes, int offset)
        {
            return
                (bytes[offset] & 0xff) << 8 | (bytes[offset + 1] & 0xff);
        }

        // The SSL patented 3-byte Value.
        /// <summary>
        /// Decodes 3 bytes at the given offset as an unsigned 24 bit (medium) big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <param name="offset">The position of the first byte.</param>
        /// <returns>The decoded value, 0 to <see cref="Medium.MAX_VALUE"/>.</returns>
        public static int byteArrayToMedium(byte[] bytes, int offset)
        {
            return
                (bytes[offset] & 0xff) << 16 |
                    (bytes[offset + 1] & 0xff) << 8 |
                    (bytes[offset + 2] & 0xff);
        }

        /// <summary>
        /// Decodes the first 4 bytes of the array as a signed 32 bit big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <returns>The decoded value.</returns>
        public static int byteArrayToInt(byte[] bytes)
        {
            return byteArrayToInt(bytes, 0);
        }

        /// <summary>
        /// Decodes 4 bytes at the given offset as a signed 32 bit big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <param name="offset">The position of the first byte.</param>
        /// <returns>The decoded value.</returns>
        public static int byteArrayToInt(byte[] bytes, int offset)
        {
            return
                (bytes[offset] & 0xff) << 24 |
                    (bytes[offset + 1] & 0xff) << 16 |
                    (bytes[offset + 2] & 0xff) << 8 |
                    (bytes[offset + 3] & 0xff);
        }

        /// <summary>
        /// Decodes 4 bytes at the given offset as a signed 32 bit little endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <param name="offset">The position of the first byte.</param>
        /// <returns>The decoded value.</returns>
        public static int byteArrayToIntLittleEndian(byte[] bytes, int offset)
        {
            return
                (bytes[offset + 3] & 0xff) << 24 |
                    (bytes[offset + 2] & 0xff) << 16 |
                    (bytes[offset + 1] & 0xff) << 8 |
                    (bytes[offset] & 0xff);
        }

        /// <summary>
        /// Decodes the first 8 bytes of the array as a signed 64 bit big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <returns>The decoded value.</returns>
        public static long byteArrayToLong(byte[] bytes)
        {
            return byteArrayToLong(bytes, 0);
        }

        /// <summary>
        /// Decodes 4 bytes at the given offset as an unsigned 32 bit big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <param name="offset">The position of the first byte.</param>
        /// <returns>The decoded value, 0 to 4294967295.</returns>
        public static long byteArray4ToLong(byte[] bytes, int offset)
        {
            return
                ((bytes[offset + 0] & 0xffL) << 24) |
                    ((bytes[offset + 1] & 0xffL) << 16) |
                    ((bytes[offset + 2] & 0xffL) << 8) |
                    ((bytes[offset + 3] & 0xffL));
        }

        /// <summary>
        /// Decodes 5 bytes at the given offset as an unsigned 40 bit big endian value. The fingerprint and device
        /// consistency code generators use this to turn hash chunks into decimal digits.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <param name="offset">The position of the first byte.</param>
        /// <returns>The decoded value, 0 to 2^40 - 1.</returns>
        public static long byteArray5ToLong(byte[] bytes, int offset)
        {
            return
                ((bytes[offset] & 0xffL) << 32) |
                ((bytes[offset + 1] & 0xffL) << 24) |
                ((bytes[offset + 2] & 0xffL) << 16) |
                ((bytes[offset + 3] & 0xffL) << 8) |
                ((bytes[offset + 4] & 0xffL));
        }

        /// <summary>
        /// Decodes 8 bytes at the given offset as a signed 64 bit big endian value.
        /// </summary>
        /// <param name="bytes">The encoded bytes.</param>
        /// <param name="offset">The position of the first byte.</param>
        /// <returns>The decoded value.</returns>
        public static long byteArrayToLong(byte[] bytes, int offset)
        {
            return
                ((bytes[offset] & 0xffL) << 56) |
                    ((bytes[offset + 1] & 0xffL) << 48) |
                    ((bytes[offset + 2] & 0xffL) << 40) |
                    ((bytes[offset + 3] & 0xffL) << 32) |
                    ((bytes[offset + 4] & 0xffL) << 24) |
                    ((bytes[offset + 5] & 0xffL) << 16) |
                    ((bytes[offset + 6] & 0xffL) << 8) |
                    ((bytes[offset + 7] & 0xffL));
        }

    }
}
