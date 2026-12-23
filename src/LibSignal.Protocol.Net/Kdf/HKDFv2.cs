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

namespace libsignal.kdf
{
    /// <summary>
    /// The legacy HKDF of message version 2, whose expand counter starts at 0 instead of 1. Only needed to
    /// derive the keys of version 2 sessions.
    /// </summary>
    [Obsolete("Use HKDFv3 over v2 for new work.")]
    public class HKDFv2 : HKDF
    {
        /// <inheritdoc/>
        protected override int getIterationStartOffset()
        {
            return 0;
        }
    }
}
