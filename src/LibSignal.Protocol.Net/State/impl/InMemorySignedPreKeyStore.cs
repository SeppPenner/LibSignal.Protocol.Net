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

namespace libsignal.state.impl
{
    /// <summary>
    /// In-memory implementation of <see cref="SignedPreKeyStore"/> that keeps the serialized signed pre key records in
    /// a dictionary. Nothing is persisted, it is meant for tests and examples.
    /// </summary>
    public class InMemorySignedPreKeyStore : SignedPreKeyStore
	{

		private readonly IDictionary<uint, byte[]> store = new Dictionary<uint, byte[]>();


		/// <summary>
		/// Loads a local <see cref="SignedPreKeyRecord"/>.
		/// </summary>
		/// <param name="signedPreKeyId">The ID of the local signed pre key record.</param>
		/// <returns>The corresponding signed pre key record.</returns>
		/// <exception cref="Exception">when there is no corresponding signed pre key record or it cannot be read.
		/// Unlike <see cref="SignedPreKeyStore.LoadSignedPreKey(uint)"/> documents, this implementation wraps the
		/// <see cref="InvalidKeyIdException"/> into a plain <see cref="Exception"/> with the same message.</exception>
		public SignedPreKeyRecord LoadSignedPreKey(uint signedPreKeyId)
		{
			try
			{
				if (!store.ContainsKey(signedPreKeyId))
				{
					throw new InvalidKeyIdException("No such signedprekeyrecord! " + signedPreKeyId);
				}

				byte[] record;
				store.TryGetValue(signedPreKeyId, out record);  // get()

				return new SignedPreKeyRecord(record);
			}
			catch (Exception e)
			{
				throw new Exception(e.Message);
			}
		}


		/// <inheritdoc/>
		public List<SignedPreKeyRecord> LoadSignedPreKeys()
		{
			try
			{
				List<SignedPreKeyRecord> results = new List<SignedPreKeyRecord>();

				foreach (byte[] serialized in store.Values) //values()
				{
					results.Add(new SignedPreKeyRecord(serialized));
				}

				return results;
			}
			catch (Exception e)
			{
				throw new Exception(e.Message);
			}
		}


		/// <inheritdoc/>
		public void StoreSignedPreKey(uint signedPreKeyId, SignedPreKeyRecord record)
		{
			store[signedPreKeyId] = record.serialize();
		}


		/// <inheritdoc/>
		public bool ContainsSignedPreKey(uint signedPreKeyId)
		{
			return store.ContainsKey(signedPreKeyId);
		}


		/// <inheritdoc/>
		public void RemoveSignedPreKey(uint signedPreKeyId)
		{
			store.Remove(signedPreKeyId);
		}
	}
}
