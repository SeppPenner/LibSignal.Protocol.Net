// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/lizard/lizard_ristretto.rs (curve25519-dalek 5.1.0).
// Original license: BSD-3-Clause.
// Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.
// Copyright (c) 2016-2021 Henry de Valence. All rights reserved.
// Copyright (c) 2025-2026 The Beneficial AI Foundation. All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
// 1. Redistributions of source code must retain the above copyright
// notice, this list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright
// notice, this list of conditions and the following disclaimer in the
// documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its
// contributors may be used to endorse or promote products derived from
// this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
// TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
// PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
// HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
// TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#nullable enable

using System;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Crypto.Ristretto.Tests;

/// <summary>Checks Lizard encoding and decoding against the dalek vectors.</summary>
[TestClass]
public sealed class LizardTests
{
    /// <summary>Checks exact compressed encodings and decoding of persisted points.</summary>
    [TestMethod]
    [DataRow("00000000000000000000000000000000", "f0b7e34484f74cf00f15024b738539738646bbbe1e9bc7509a676815227e774f")]
    [DataRow("01010101010101010101010101010101", "cc92e81f585afc5caac88660d8d17e9025a44489a363042123f6af0702156e65")]
    [DataRow("000102030405060708090a0b0c0d0e0f", "c830573f8a8e7778671f76cdc796dc0a235cf177f197d9fcba06e84e96247444")]
    [DataRow("dddddddddddddddddddddddddddddddd", "ccb60554c081841037f821fa827b6a5bc2531f80e2647f1a858611f4ccfe3056")]
    public void UpstreamVectors(string payload, string encoding)
    {
        var data = Convert.FromHexString(payload);
        var expected = Convert.FromHexString(encoding);
        var point = RistrettoPoint.LizardEncode(data);
        CollectionAssert.AreEqual(expected, point.Encode());

        var decoded = new byte[16];
        Assert.IsTrue(point.TryLizardDecode(decoded));
        CollectionAssert.AreEqual(data, decoded);
        Assert.IsTrue(RistrettoPoint.Decode(expected).TryLizardDecode(decoded));
        CollectionAssert.AreEqual(data, decoded);
    }

    /// <summary>Checks that points outside the Lizard image fail to decode.</summary>
    [TestMethod]
    public void NonLizardPoints()
    {
        Span<byte> payload = stackalloc byte[16];
        Assert.IsFalse(RistrettoPoint.Identity.TryLizardDecode(payload));
        for (byte i = 0; i < 16; i++)
        {
            var point = RistrettoPoint.FromUniformBytes(SHA512.HashData([i]));
            Assert.IsFalse(point.TryLizardDecode(payload));
        }
    }

    /// <summary>The inverse enumerates the original field element under both signs.</summary>
    [TestMethod]
    public void ElligatorPreimages()
    {
        Span<RistrettoPoint.Preimage> candidates = stackalloc RistrettoPoint.Preimage[16];
        Span<byte> encoded = stackalloc byte[32];
        for (byte i = 0; i < 16; i++)
        {
            var input = SHA256.HashData([i]);
            input[31] &= 0x7f;
            var point = RistrettoPoint.Decode(RistrettoPoint.MapToCurve(input).Encode());
            point.FindPreimages(candidates);
            bool found = false;
            for (int j = 0; j < candidates.Length; j++)
            {
                if (candidates[j].ValidMask == 0)
                    continue;
                candidates[j].Value.WriteBytes(encoded);
                Assert.AreEqual(j / 8, encoded[0] & 1);
                Assert.AreEqual(point, RistrettoPoint.MapToCurve(encoded));
                found |= input.AsSpan().SequenceEqual(encoded);
            }
            Assert.IsTrue(found);
        }
    }
}
