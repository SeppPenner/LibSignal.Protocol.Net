// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/authenticator/serialize.rs, src/incremental_mlkem768.rs and src/v1/unchunked/send_ct/serialize.rs (spqr v1.7.1).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Spqr.V1.Unchunked;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Kem = LibSignal.Crypto.MlKem.MlKem768Incremental;
using U = LibSignal.Spqr.Proto.V1State.Types.Unchunked.Types;

namespace LibSignal.Spqr.Tests;

/// <summary>Exercises the authenticator and the incremental ML-KEM calls used by SPQR.</summary>
[TestClass]
public sealed class CryptoAdapterTests
{
    /// <summary>Authenticators preserve MAC outputs across serialization.</summary>
    [TestMethod]
    public void AuthenticatorRoundTrip()
    {
        var key = new byte[32];
        Array.Fill(key, (byte)42);
        var auth = Authenticator.Create(key, 1);
        byte[] expected = auth.MacCiphertext(1, "123"u8);
        var restored = Authenticator.FromProto(Proto.Authenticator.Parser.ParseFrom(auth.ToProto().ToByteArray()));
        CollectionAssert.AreEqual(expected, restored.MacCiphertext(1, "123"u8));
        restored.VerifyCiphertext(1, "123"u8, expected);
        Assert.AreEqual(Error.MacVerifyFailed, Assert.ThrowsExactly<SpqrException>(
            () => restored.VerifyCiphertext(2, "123"u8, expected)).Kind);
    }

    /// <summary>The unchunked key and ciphertext transitions derive the same epoch secret.</summary>
    [TestMethod]
    public void IncrementalMlKemRoundTrip()
    {
        var rng = new TestRandom(321);
        var (headerSent, header, headerMac) = SendEk.SendHeader(SendEk.Initial("1"u8), rng);
        var receivedHeader = SendCt.RecvHeader(SendCt.Initial("1"u8), header, headerMac);
        var (ct1Sent, ct1, sendKey) = SendCt.SendCt1(receivedHeader, rng);
        var (ekSent, ek) = SendEk.SendKey(headerSent);
        var ekReceived = SendCt.RecvEk(ct1Sent, ek.ToByteArray());
        var (_, ct2, ctMac) = SendCt.SendCt2(ekReceived);
        var (_, recvKey) = SendEk.RecvCt2(SendEk.RecvCt1(ekSent, ct1), ct2, ctMac);
        Assert.AreEqual(sendKey.Epoch, recvKey.Epoch);
        CollectionAssert.AreEqual(sendKey.Secret, recvKey.Secret);
    }

    /// <summary>Both incoming and stored encapsulation keys enforce the ML-KEM coefficient bound.</summary>
    [TestMethod]
    public void NonCanonicalEncapsulationKey()
    {
        var rng = new TestRandom(331);
        var (headerSent, header, mac) = SendEk.SendHeader(SendEk.Initial("1"u8), rng);
        var (state, _, _) = SendCt.SendCt1(SendCt.RecvHeader(SendCt.Initial("1"u8), header, mac), rng);
        var bytes = headerSent.Ek.ToByteArray();
        var valid = SendCt.RecvEk(state, bytes);
        Assert.IsTrue(Kem.EkCanonical(bytes));
        Assert.AreSame(valid, SendCt.Decode(valid));
        bytes[0] = 0x01;
        bytes[1] = (byte)((bytes[1] & 0xF0) | 0x0D);
        Assert.IsFalse(Kem.EkCanonical(bytes));
        Assert.IsFalse(Kem.ValidatePkBytes(header, bytes));
        Assert.IsFalse(Kem.EkCanonical(headerSent.Ek.Span[1..]));
        Assert.AreEqual(Error.ErroneousDataReceived,
            Assert.ThrowsExactly<SpqrException>(() => SendCt.RecvEk(state, bytes)).Kind);
        valid.Ek = ByteString.CopyFrom(bytes);
        Assert.AreEqual(Error.StateDecode, Assert.ThrowsExactly<SpqrException>(() => SendCt.Decode(valid)).Kind);
    }

    /// <summary>Both byte orders are accepted for stored valid states, with strict coefficient bounds.</summary>
    [TestMethod]
    public void EncapsulationStateRangeCheck()
    {
        var rng = new TestRandom(347);
        var (_, header, mac) = SendEk.SendHeader(SendEk.Initial("1"u8), rng);
        var (state, _, _) = SendCt.SendCt1(SendCt.RecvHeader(SendCt.Initial("1"u8), header, mac), rng);
        byte[] canonical = state.Es.ToByteArray();
        byte[] swapped = (byte[])canonical.Clone();
        for (int i = 0; i < swapped.Length - 32; i += 2)
            (swapped[i], swapped[i + 1]) = (swapped[i + 1], swapped[i]);
        Assert.IsTrue(Kem.EncapsulationStateIsUsable(canonical));
        Assert.IsTrue(Kem.EncapsulationStateIsUsable(swapped));
        CollectionAssert.AreEqual(canonical, Kem.RepairLegacyEncapsulationState(swapped));
        foreach (int offset in new[] { 0, 2, 1534, 1536, 1538, 2046 })
        {
            foreach (var source in new[] { canonical, swapped })
            {
                var invalid = (byte[])source.Clone();
                invalid[offset] = invalid[offset + 1] = 0x7F;
                Assert.IsFalse(Kem.EncapsulationStateIsUsable(invalid));
                var stored = new U.Ct1Sent(state) { Es = ByteString.CopyFrom(invalid) };
                Assert.AreEqual(Error.StateDecode, Assert.ThrowsExactly<SpqrException>(() => SendCt.Decode(stored)).Kind);
            }
        }

        canonical[0] = 0x01;
        canonical[1] = 0x0D;
        Assert.IsFalse(Kem.EncapsulationStateIsUsable(canonical));
        canonical[1] = 0x0C;
        Assert.IsTrue(Kem.EncapsulationStateIsUsable(canonical));
    }
}
