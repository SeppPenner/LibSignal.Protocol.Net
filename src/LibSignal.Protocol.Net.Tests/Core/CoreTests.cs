// Copyright 2020-2024 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/core/src/address.rs, e164.rs, curve.rs and curve/curve25519.rs (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Core;

/// <summary>Verifies the core Signal key and address types.</summary>
[TestClass]
public sealed class CoreTests
{
    /// <summary>Verifies an upstream core contract.</summary>
    [TestMethod]
    public void CurveAgreement()
    {
        var alice = PrivateKey.Deserialize(Convert.FromHexString(
            "C806439DC9D2C476FFED8F2580C0888D58AB406BF7AE3698879021B96BB4BF59"));
        var bob = PrivateKey.Deserialize(Convert.FromHexString(
            "B03B34C33A1C44F225B662D2BF4859B8135411FA7B0386D45FB75DC5B91B4466"));
        var alicePublic = alice.GetPublicKey();
        var bobPublic = bob.GetPublicKey();
        CollectionAssert.AreEqual(Convert.FromHexString(
            "1BB75966F2E93A3691DFFF942BB2A466A1C08B8D78CA3F4D6DF8B8BFA2E4EE28"),
            alicePublic.GetPublicKeyBytes());
        CollectionAssert.AreEqual(Convert.FromHexString(
            "653614993D2B15EE9E5FD3D86CE719EF4EC1DAAE1886A87B3F5FA9565A27A22F"),
            bobPublic.GetPublicKeyBytes());
        byte[] shared = Convert.FromHexString("325F239328941CED6E673B86BA41017448E99B649A9C3806C1DD7CA4C477E629");
        CollectionAssert.AreEqual(shared, alice.CalculateAgreement(bobPublic));
        CollectionAssert.AreEqual(shared, bob.CalculateAgreement(alicePublic));
        Assert.IsTrue(alicePublic.IsCanonical());
        Assert.IsTrue(bobPublic.IsCanonical());
        var zero = PublicKey.FromDjbPublicKeyBytes(new byte[32]);
        Assert.IsFalse(zero.IsCanonical());
        Assert.AreEqual(CurveError.InvalidKeyAgreement,
            Assert.ThrowsExactly<CurveException>(() => alice.CalculateAgreement(zero)).Error);
    }

    /// <summary>Verifies an upstream core contract.</summary>
    [TestMethod]
    public void VerifySignatureVector()
    {
        var key = PublicKey.FromDjbPublicKeyBytes(Convert.FromHexString(
            "AB7E717D4A163B7D9A1D8071DFE9DCF8CDCD1CEA3339B6356BE84D887E322C64"));
        byte[] message = Convert.FromHexString("05EDCE9D9C415CA78CB7252E72C2C4A554D3EB29485A0E1D503118D1A82D99FB4A");
        byte[] signature = Convert.FromHexString(
            "5DE88CA9A89B4A115DA79109C67C9C7464A3E4180274F1CB8C63C2984E286DFB" +
            "EDE82DEB9DCD9FAE0BFBB821569B3D9001BD8130CD11D486CEF047BD60B86E88");

        Assert.IsTrue(key.VerifySignature(message, signature));
        for (int i = 0; i < signature.Length; i++)
        {
            signature[i] ^= 1;
            Assert.IsFalse(key.VerifySignature(message, signature));
            signature[i] ^= 1;
        }
    }

    /// <summary>Verifies an upstream core contract.</summary>
    [TestMethod]
    public void LargeMultipartSignatures()
    {
        KeyPair pair = KeyPair.Generate();
        byte[] message = new byte[1024 * 1024];
        byte[] signature = pair.CalculateSignature(message);
        Assert.IsTrue(pair.PublicKey.VerifySignatureForMultipartMessage(
            [message.AsMemory(0, 7), message.AsMemory(7)], signature));
        message[0] ^= 1;
        Assert.IsFalse(pair.PublicKey.VerifySignature(message, signature));
        signature = pair.PrivateKey.CalculateSignatureForMultipartMessage(
            [message.AsMemory(0, 20), message.AsMemory(20)]);
        Assert.IsTrue(pair.PublicKey.VerifySignature(message, signature));
    }

    /// <summary>Verifies an upstream core contract.</summary>
    [TestMethod]
    public void ServiceIdFormats()
    {
        Guid uuid = Guid.Parse("8c78cd2a-16ff-427d-83dc-1a5e36ce713d");
        var aci = new Aci(uuid);
        var pni = new Pni(uuid);
        byte[] bytes = Convert.FromHexString("8C78CD2A16FF427D83DC1A5E36CE713D");

        CollectionAssert.AreEqual(bytes, aci.ToBinary());
        CollectionAssert.AreEqual((byte[])[0, .. bytes], aci.ToFixedWidthBinary());
        CollectionAssert.AreEqual((byte[])[1, .. bytes], pni.ToBinary());
        Assert.AreEqual(aci, Aci.ParseBinary(aci.ToBinary()));
        Assert.AreEqual(aci, Aci.ParseFixedWidthBinary(aci.ToFixedWidthBinary()));
        Assert.AreEqual(pni, Pni.ParseBinary(pni.ToBinary()));
        Assert.AreEqual(pni, Pni.ParseFixedWidthBinary(pni.ToFixedWidthBinary()));
        Assert.AreEqual(aci, Aci.Parse("8C78CD2A-16FF-427D-83DC-1A5E36CE713D"));
        Assert.AreEqual(pni, Pni.Parse("PNI:8C78CD2A-16FF-427D-83DC-1A5E36CE713D"));
        Assert.IsNull(ServiceId.ParseBinary(aci.ToFixedWidthBinary()));
        Assert.IsNull(ServiceId.Parse("ACI:" + aci));
        Assert.IsNull(ServiceId.Parse("pni:" + aci));
        Assert.AreEqual("PNI:8c78cd2a-16ff-427d-83dc-1a5e36ce713d.127", pni.ToServiceId()
            .ToProtocolAddress(new DeviceId(127)).ToString());
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new DeviceId(128));
    }

    /// <summary>Verifies an upstream core contract.</summary>
    [TestMethod]
    public void E164Formats()
    {
        E164 number = E164.Parse("+18005550101");
        Assert.AreEqual(number, E164.Parse("18005550101"));
        Assert.AreEqual(number, E164.FromBigEndianBytes(number.ToBigEndianBytes()));
        Assert.AreEqual("+18005550101", number.ToString());
        Assert.IsNull(E164.FromBigEndianBytes(new byte[8]));
    }
}
