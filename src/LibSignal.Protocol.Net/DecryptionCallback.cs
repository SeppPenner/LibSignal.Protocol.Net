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

namespace libsignal
{
    /// <summary>
    /// A callback that <see cref="SessionCipher"/> invokes after a message has been decrypted, but before the
    /// updated session state is stored in the session store.
    /// </summary>
    public interface DecryptionCallback
    {
        /// <summary>
        /// Handles the decrypted plaintext. This allows an implementation to persist the plaintext first, in case
        /// a crash happens between the session state being updated and the plaintext being stored.
        /// </summary>
        /// <param name="plaintext">The decrypted plaintext.</param>
        void handlePlaintext(byte[] plaintext);
    }
}
