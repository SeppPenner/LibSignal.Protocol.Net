// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/ristretto.rs and src/scalar.rs (curve25519-dalek 5.1.0).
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
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Crypto.Ristretto.Tests;

/// <summary>Checks Ristretto255 against upstream vectors and the libsodium implementation.</summary>
[TestClass]
public sealed class RistrettoTests
{
    /// <summary>Checks the encodings of the first sixteen generator multiples.</summary>
    [TestMethod]
    [DataRow(0, "0000000000000000000000000000000000000000000000000000000000000000")]
    [DataRow(1, "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")]
    [DataRow(2, "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919")]
    [DataRow(3, "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259")]
    [DataRow(4, "da80862773358b466ffadfe0b3293ab3d9fd53c5ea6c955358f568322daf6a57")]
    [DataRow(5, "e882b131016b52c1d3337080187cf768423efccbb517bb495ab812c4160ff44e")]
    [DataRow(6, "f64746d3c92b13050ed8d80236a7f0007c3b3f962f5ba793d19a601ebb1df403")]
    [DataRow(7, "44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d")]
    [DataRow(8, "903293d8f2287ebe10e2374dc1a53e0bc887e592699f02d077d5263cdd55601c")]
    [DataRow(9, "02622ace8f7303a31cafc63f8fc48fdc16e1c8c8d234b2f0d6685282a9076031")]
    [DataRow(10, "20706fd788b2720a1ed2a5dad4952b01f413bcf0e7564de8cdc816689e2db95f")]
    [DataRow(11, "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42")]
    [DataRow(12, "e4549ee16b9aa03099ca208c67adafcafa4c3f3e4e5303de6026e3ca8ff84460")]
    [DataRow(13, "aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f")]
    [DataRow(14, "46376b80f409b29dc2b5f6f0c52591990896e5716f41477cd30085ab7f10301e")]
    [DataRow(15, "e0c418f7c8d9c4cdd7395b93ea124f3ad99021bb681dfc3302a9d99a2e53e64e")]
    public void GeneratorMultiples(int multiplier, string encoding)
    {
        var expected = Convert.FromHexString(encoding);
        var point = RistrettoPoint.BasePoint * Scalar.FromUInt64((ulong)multiplier);
        CollectionAssert.AreEqual(expected, point.Encode());
        Assert.AreEqual(point, RistrettoPoint.Decode(expected));
        Assert.AreEqual(point.GetHashCode(), RistrettoPoint.Decode(expected).GetHashCode());
    }

    /// <summary>Rejects negative and noncanonical compressed field elements.</summary>
    [TestMethod]
    [DataRow("a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352")]
    [DataRow("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
    [DataRow("0000000000000000000000000000000000000000000000000000000000000080")]
    [DataRow("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
    [DataRow("")]
    public void RejectsInvalidPoint(string encoding) =>
        Assert.IsFalse(RistrettoPoint.TryDecode(Convert.FromHexString(encoding), out _));

    /// <summary>Checks scalar multiplication, inversion, and wide reduction against dalek vectors.</summary>
    [TestMethod]
    public void ScalarVectors()
    {
        var xBytes = Convert.FromHexString("4e5ab4345d4708845913b4641bc27d5252a585101bcc4244d449f4a879d9f204");
        var x = Scalar.FromBytesModOrder(xBytes);
        var y = Scalar.FromBytesModOrder(Convert.FromHexString("907633fe1c4b66a4a28d2dd7678386c353d0de5455d4fc9de8ef7ac31f35bb05"));
        var inverse = x.Invert();
        CollectionAssert.AreEqual(Convert.FromHexString("1cdc17fce0e9a5bbd9247e56bb016347bbba31edd5a9bb96d50bcd7a3f962a0f"), inverse.ToBytes());
        Assert.AreEqual(Scalar.One, x * inverse);
        CollectionAssert.AreEqual(Convert.FromHexString("6c3374a1894f62210aaa2fe186a6f92ce0aa75c2779581c295fc08179a73940c"), (x * y).ToBytes());
        CollectionAssert.AreEqual(Convert.FromHexString("d89ab38bd279024745639ed817ad3f64cc005b32db9939f91c521fc564a5c008"),
            Scalar.FromBytesModOrderWide([.. xBytes, .. xBytes]).ToBytes());

        var maximum = new byte[32];
        Array.Fill(maximum, (byte)255);
        CollectionAssert.AreEqual(Convert.FromHexString("1c95988d7431ecd670cf7d73f45befc6feffffffffffffffffffffffffffff0f"),
            Scalar.FromBytesModOrder(maximum).ToBytes());
    }

    /// <summary>The canonical decoder accepts l minus one and rejects l and larger integers.</summary>
    [TestMethod]
    public void CanonicalScalar()
    {
        var orderMinusOne = Convert.FromHexString("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        Assert.IsTrue(Scalar.TryFromCanonicalBytes(orderMinusOne, out var scalar));
        Assert.AreEqual(-Scalar.One, scalar);
        Assert.AreEqual(Scalar.Zero, scalar + Scalar.One);
        orderMinusOne[0]++;
        Assert.IsFalse(Scalar.TryFromCanonicalBytes(orderMinusOne, out _));
        Assert.AreEqual(Scalar.Zero, Scalar.FromBytesModOrder(orderMinusOne));
        orderMinusOne[31] |= 0x80;
        Assert.IsFalse(Scalar.TryFromCanonicalBytes(orderMinusOne, out _));
    }

    /// <summary>Cross-checks hashing, point addition, scalar multiplication and reduction against libsodium.</summary>
    [TestMethod]
    public void SodiumInteroperability()
    {
        Assert.IsGreaterThanOrEqualTo(0, SodiumInit());

        var expected = new byte[32];
        var expectedScalar = new byte[32];
        var basePoint = RistrettoPoint.BasePoint;
        for (byte i = 0; i < 12; i++)
        {
            byte[] uniform = SHA512.HashData([i, 0]);
            var point = RistrettoPoint.FromUniformBytes(uniform);
            Assert.AreEqual(0, SodiumFromHash(expected, uniform));
            CollectionAssert.AreEqual(expected, point.Encode());
            Assert.AreEqual(1, SodiumIsValidPoint(expected));
            Assert.AreEqual(point, RistrettoPoint.Decode(expected));

            byte[] wideScalar = SHA512.HashData([i, 1]);
            var scalar = Scalar.FromBytesModOrderWide(wideScalar);
            SodiumReduce(expectedScalar, wideScalar);
            CollectionAssert.AreEqual(expectedScalar, scalar.ToBytes());

            Assert.AreEqual(0, SodiumMultiply(expected, expectedScalar, point.Encode()));
            CollectionAssert.AreEqual(expected, (scalar * point).Encode());
            Assert.AreEqual(0, SodiumMultiplyBase(expected, expectedScalar));
            CollectionAssert.AreEqual(expected, (scalar * basePoint).Encode());

            Assert.AreEqual(0, SodiumAdd(expected, point.Encode(), basePoint.Encode()));
            CollectionAssert.AreEqual(expected, (point + basePoint).Encode());
            var other = Scalar.FromUInt64(i);
            Assert.AreEqual(scalar * point + other * basePoint,
                RistrettoPoint.MultiscalarMultiply([scalar, other], [point, basePoint]));
        }
    }

    [DllImport("libsodium", EntryPoint = "sodium_init", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumInit();

    [DllImport("libsodium", EntryPoint = "crypto_core_ristretto255_from_hash", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumFromHash([Out] byte[] result, byte[] uniform);

    [DllImport("libsodium", EntryPoint = "crypto_core_ristretto255_is_valid_point", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumIsValidPoint(byte[] point);

    [DllImport("libsodium", EntryPoint = "crypto_core_ristretto255_scalar_reduce", CallingConvention = CallingConvention.Cdecl)]
    private static extern void SodiumReduce([Out] byte[] result, byte[] wide);

    [DllImport("libsodium", EntryPoint = "crypto_scalarmult_ristretto255", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumMultiply([Out] byte[] result, byte[] scalar, byte[] point);

    [DllImport("libsodium", EntryPoint = "crypto_scalarmult_ristretto255_base", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumMultiplyBase([Out] byte[] result, byte[] scalar);

    [DllImport("libsodium", EntryPoint = "crypto_core_ristretto255_add", CallingConvention = CallingConvention.Cdecl)]
    private static extern int SodiumAdd([Out] byte[] result, byte[] left, byte[] right);
}
