// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs and rust/protocol/tests/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using EncodedSender = LibSignal.Protocol.Proto.SealedSender.SenderCertificate;

namespace LibSignal.Protocol.Net.Tests.Protocol;

/// <summary>Checks sealed sender certificates and upstream signed fixtures.</summary>
[TestClass]
public sealed class SealedSenderCertificateTests
{
    private const string SenderUuid = "aaaaaaaa-7000-11eb-b32a-33b8a8a487a6";
    private static readonly Timestamp Expiration = new(31337);

    /// <summary>Validates an issued server certificate, including revocation and every single-bit mutation.</summary>
    [TestMethod]
    [DataRow(1u, true)]
    [DataRow(0xDEADC357u, false)]
    public void ServerCertificateValidation(uint id, bool valid)
    {
        var root = KeyPair.Generate();
        var signer = KeyPair.Generate();
        var cert = ServerCertificate.Create(id, signer.PublicKey, root.PrivateKey);
        var recovered = ServerCertificate.Deserialize(cert.Serialize());
        Assert.AreEqual(id, recovered.KeyId);
        Assert.AreEqual(signer.PublicKey, recovered.PublicKey);
        Assert.AreEqual(valid, recovered.Validate(root.PublicKey));
        Assert.IsFalse(recovered.Validate(KeyPair.Generate().PublicKey));
        if (valid)
            RejectBitFlips(cert.Serialize(), bytes => ServerCertificate.Deserialize(bytes).Validate(root.PublicKey));
    }

    /// <summary>Validates the sender chain, including expiry, multiple roots and every single-bit mutation.</summary>
    [TestMethod]
    public void SenderCertificateValidation()
    {
        var root = KeyPair.Generate();
        var signer = KeyPair.Generate();
        var senderKey = KeyPair.Generate().PublicKey;
        var wrongRoot = KeyPair.Generate().PublicKey;
        var cert = SenderCertificate.Create(SenderUuid, "+14155550123", senderKey, new DeviceId(127), Expiration,
            ServerCertificate.Create(1, signer.PublicKey, root.PrivateKey), signer.PrivateKey);
        var recovered = SenderCertificate.Deserialize(cert.Serialize());
        Assert.AreEqual(SenderUuid, recovered.SenderUuid);
        Assert.AreEqual("+14155550123", recovered.SenderE164);
        Assert.AreEqual(senderKey, recovered.Key);
        Assert.AreEqual(new DeviceId(127), recovered.SenderDeviceId);
        Assert.AreEqual(Expiration, recovered.Expiration);
        Assert.IsTrue(recovered.Validate(root.PublicKey, Expiration));
        Assert.IsTrue(recovered.ValidateWithTrustRoots([wrongRoot, root.PublicKey, wrongRoot], Expiration));
        Assert.IsFalse(recovered.ValidateWithTrustRoots([wrongRoot], Expiration));
        Assert.IsFalse(recovered.ValidateWithTrustRoots([], Expiration));
        Assert.IsFalse(recovered.Validate(root.PublicKey, Expiration.AddMilliseconds(1)));
        RejectBitFlips(cert.Serialize(), bytes => SenderCertificate.Deserialize(bytes).Validate(root.PublicKey, Expiration));
    }

    /// <summary>Preserves unknown fields, binary UUIDs and referenced server certificates from the Rust fixtures.</summary>
    [TestMethod]
    [DataRow(0,
        "100119697a0000000000002221056c9d1f8deb82b9a898f9c277a1b74989ec009afb5c0acb5e8e69e3d5ca29d6322a690a2508011221053b03ca070e6f6b2f271d32f27321689cdf4e59b106c10b58fbe15063ed868a5a124024bc92954e52ad1a105b5bda85c9db410dcfeb42a671b45a523b3a46e9594a8bde0efc671d8e8e046b32c67f59b80a46ffdf24071850779bc21325107902af89322461616161616161612d373030302d313165622d623332612d333362386138613438376136ba3e136372617368696e6720726967687420646f776e",
        "a22d8f86f5d00794f319add821e342c6ffffb6b34f741e569f8b321ab0255f2d1757ecf648e53a3602cae8f09b3fc80dcf27534d67efd272b6739afc31f75c8c")]
    [DataRow(1,
        "100119697a000000000000222105e083a8ce423d1c1955174107a85a6a7f3bcbf566723624077f75eafe8e0a07752a690a25080112210507a24397ae27d06fa76d2f02cfb5546e0b23a7e0c3670c1eb1e73b135a8e1e4d12407d127509ae1f5e9dcaa511793d3e94350dcb269e4ca54500da6e1f4dc13d95940c15badef019edfe8666315500c54e4489d4b83f6ce79c7f65c9772a1a83d88c3a10aaaaaaaa700011ebb32a33b8a8a487a6",
        "755c428e9bf6ba367152f1e545834649b4e8f70df8383a352a953fdb774862af5d42fab573fc52b90ad47c331c36f93b1a4fa7a2504917d895452ffe7f44bd0e")]
    [DataRow(2,
        "100119697a000000000000222105d75b13e15c7700079dd226f51e5a790ba395e819e88a74d0cf5cedfad8b4334840d786df9a07322461616161616161612d373030302d313165622d623332612d333362386138613438376136",
        "e62667bce627caed56ca2ab309b6ae7bc890a30a7482c0e1fd77ec9c3b7528abfd45c8c42b240509a71d973ef5e0f1dbd2685fe01410f0fdbaa8fb247a67e08f")]
    public void SignedFixture(int index, string signedHex, string signatureHex)
    {
        byte[] signed = Convert.FromHexString(signedHex);
        byte[] signature = Convert.FromHexString(signatureHex);
        byte[] bytes = Wrap(signed, signature);
        var cert = SenderCertificate.Deserialize(bytes);
        var root = PrivateKey.Deserialize(new byte[32]).GetPublicKey();
        Assert.AreEqual(SenderUuid, cert.SenderUuid);
        Assert.IsNull(cert.SenderE164);
        Assert.AreEqual(new DeviceId(1), cert.SenderDeviceId);
        Assert.AreEqual(Expiration, cert.Expiration);
        Assert.IsTrue(cert.Validate(root, Expiration.SubtractMilliseconds(1)));
        CollectionAssert.AreEqual(bytes, cert.Serialize());
        CollectionAssert.AreEqual(signed, cert.GetCertificate());
        CollectionAssert.AreEqual(signature, cert.GetSignature());
        if (index == 2)
        {
            Assert.AreEqual(0x7357C357u, cert.Signer.KeyId);
            var payload = EncodedSender.Types.Certificate.Parser.ParseFrom(signed);
            payload.Id = 0xDEADC357;
            var unknown = SenderCertificate.Deserialize(Wrap(payload.ToByteArray(), signature));
            Assert.AreEqual(SignalProtocolError.UnknownSealedSenderServerCertificateId,
                Assert.ThrowsExactly<SignalProtocolException>(() => unknown.Validate(root, Expiration)).Error);
        }
    }

    /// <summary>Verifies the staging, production and test server certificate fixtures under their respective roots.</summary>
    [TestMethod]
    public void VerifyKnownCertificates()
    {
        CollectionAssert.AreEquivalent(new uint[] { 2, 3, 0x7357C357 },
            new System.Collections.Generic.List<uint>(KnownServerCertificates.Entries.Keys).ToArray());
        foreach (var (id, (root, cert)) in KnownServerCertificates.Entries)
        {
            Assert.AreEqual(id, cert.KeyId);
            Assert.IsTrue(cert.Validate(root));
        }
    }

    private static byte[] Wrap(byte[] payload, byte[] signature) => new EncodedSender
    {
        Certificate = ByteString.CopyFrom(payload),
        Signature = ByteString.CopyFrom(signature),
    }.ToByteArray();

    private static void RejectBitFlips(byte[] serialized, Func<byte[], bool> validates)
    {
        for (int bit = 0; bit < serialized.Length * 8; bit++)
        {
            serialized[bit / 8] ^= (byte)(1 << (bit % 8));
            try
            {
                Assert.IsFalse(validates(serialized), $"Certificate validated after flipping bit {bit}.");
            }
            catch (SignalProtocolException exception) when (exception.Error is
                SignalProtocolError.InvalidProtobufEncoding or SignalProtocolError.BadKeyLength or
                SignalProtocolError.BadKeyType or SignalProtocolError.NoKeyTypeIdentifier or
                SignalProtocolError.UnknownSealedSenderServerCertificateId)
            {
                // A mutated certificate may fail to parse before its signature can be checked.
            }
            finally
            {
                serialized[bit / 8] ^= (byte)(1 << (bit % 8));
            }
        }
    }
}
