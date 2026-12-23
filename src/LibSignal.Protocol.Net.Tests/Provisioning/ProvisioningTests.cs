// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/provisioning/src/v1.rs and rust/provisioning/src/v2.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Provisioning;
using LibSignal.Provisioning.Proto;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Provisioning;

/// <summary>Checks provisioning against the upstream vectors and validation cases.</summary>
[TestClass]
public sealed class ProvisioningTests
{
    /// <summary>Reads the five Signal Android v1 vectors embedded in upstream Rust.</summary>
    public static IEnumerable<object[]> V1Vectors => ReadVectors("v1_test_vectors");

    /// <summary>Reads the sixteen upstream hybrid HPKE vectors.</summary>
    public static IEnumerable<object[]> V2Vectors => ReadVectors("v2_test_vectors");

    /// <summary>Checks the v1 keys, envelope and recovered message.</summary>
    [TestMethod]
    [DynamicData(nameof(V1Vectors))]
    public void V1KnownAnswers(JsonElement vector)
    {
        var recipient = new ProvisioningCipherV1(PrivateKey.Deserialize(Hex(vector, "recipient_private_key")));
        PrivateKey ephemeral = PrivateKey.Deserialize(Hex(vector, "ephemeral_private_key"));
        byte[] publicKey = recipient.GetPublicKey();
        byte[] message = Encoding.UTF8.GetBytes(vector.GetProperty("plaintext").GetString()!);
        byte[] envelope = Hex(vector, "provision_envelope");
        CollectionAssert.AreEqual(Hex(vector, "recipient_public_key"), publicKey);
        CollectionAssert.AreEqual(Hex(vector, "ephemeral_public_key"), ephemeral.GetPublicKey().Serialize());
        CollectionAssert.AreEqual(envelope, ProvisioningCipherV1.Encrypt(ephemeral, publicKey, Hex(vector, "iv"), message));
        CollectionAssert.AreEqual(message, recipient.Decrypt(envelope));
    }

    /// <summary>Checks the hybrid key schedule, envelope, payload and exporters.</summary>
    [TestMethod]
    [DynamicData(nameof(V2Vectors))]
    public void V2KnownAnswers(JsonElement vector)
    {
        ProvisioningType type = vector.GetProperty("prov_type").GetString() == "rereg"
            ? ProvisioningType.Rereg : ProvisioningType.Link;
        byte[] ikm = Hex(vector, "ikm");
        byte[] psk = Hex(vector, "psk");
        using var recipient = new ProvisioningCipherV2(ikm, psk, type);
        Span<byte> seed = stackalloc byte[32];
        ProvisioningHpke.DeriveKeyPairSeed(ikm, seed);
        CollectionAssert.AreEqual(Hex(vector, "dk"), seed.ToArray());
        byte[] publicKey = recipient.GetPublicKey();
        byte[] message = Hex(vector, "payload");
        byte[] envelope = Hex(vector, "provision_envelope");
        CollectionAssert.AreEqual(Hex(vector, "ek"), publicKey);
        CollectionAssert.AreEqual(Hex(vector, "pkh"), recipient.GetPublicKeyHash());
        Assert.IsTrue(ProvisioningCipherV2.PublicKeyHashMatches(publicKey, Hex(vector, "pkh")));
        EncryptedProvisioningMessage encrypted =
            ProvisioningCipherV2.Encrypt(publicKey, psk, message, type, Hex(vector, "encap_randomness"));
        CollectionAssert.AreEqual(envelope, encrypted.Envelope);
        CollectionAssert.AreEqual(Hex(vector, "pts"), encrypted.ProvisionTimeSecret);
        CollectionAssert.AreEqual(Hex(vector, "secondary_uid"), encrypted.SecondaryUid);
        DecryptedProvisioningMessage decrypted = recipient.Decrypt(envelope);
        CollectionAssert.AreEqual(message, decrypted.Message);
        CollectionAssert.AreEqual(encrypted.ProvisionTimeSecret, decrypted.ProvisionTimeSecret);
        CollectionAssert.AreEqual(encrypted.SecondaryUid, decrypted.SecondaryUid);
        Assert.ThrowsExactly<ObjectDisposedException>(() => recipient.Decrypt(envelope));
    }

    /// <summary>Checks padded and unpadded message lengths using independently generated keys.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(15)]
    [DataRow(16)]
    [DataRow(17)]
    [DataRow(1000)]
    public void RoundTrip(int length)
    {
        byte[] message = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        var v1 = ProvisioningCipherV1.Generate();
        byte[] encrypted = ProvisioningCipherV1.Encrypt(v1.GetPublicKey(), message);
        ProvisionEnvelope envelope = ProvisionEnvelope.Parser.ParseFrom(encrypted);
        Assert.HasCount(33, envelope.PublicKey);
        Assert.AreEqual(5, envelope.PublicKey[0]);
        Assert.AreEqual(1, envelope.Body[0]);
        Assert.HasCount(49 + (1 + length / 16) * 16, envelope.Body);
        CollectionAssert.AreEqual(message, v1.Decrypt(encrypted));

        foreach (ProvisioningType type in Enum.GetValues<ProvisioningType>())
        {
            using var v2 = ProvisioningCipherV2.Generate(type);
            EncryptedProvisioningMessage sent = ProvisioningCipherV2.Encrypt(v2.GetPublicKey(), v2.GetPresharedKey(),
                message, type);
            envelope = ProvisionEnvelope.Parser.ParseFrom(sent.Envelope);
            Assert.IsTrue(envelope.PublicKey.IsEmpty);
            Assert.HasCount(ProvisioningCipherV2.PublicKeySize, envelope.EncappedKeyV2);
            Assert.HasCount(length + 16, envelope.Body);
            DecryptedProvisioningMessage received = v2.Decrypt(sent.Envelope);
            CollectionAssert.AreEqual(message, received.Message);
            CollectionAssert.AreEqual(sent.ProvisionTimeSecret, received.ProvisionTimeSecret);
            CollectionAssert.AreEqual(sent.SecondaryUid, received.SecondaryUid);
        }
    }

    /// <summary>Checks malformed v1 envelopes, key validation and authentication errors.</summary>
    [TestMethod]
    public void V1RejectsInvalidInputs()
    {
        var recipient = ProvisioningCipherV1.Generate();
        byte[] publicKey = recipient.GetPublicKey();
        byte[] wire = ProvisioningCipherV1.Encrypt(publicKey, "hello"u8);
        ProvisionEnvelope sample = ProvisionEnvelope.Parser.ParseFrom(wire);

        AssertError(ProvisioningError.InvalidProtobuf, () => recipient.Decrypt([0xff]));
        Reject(sample, envelope => envelope.PublicKey = ByteString.Empty, ProvisioningError.MalformedPublicKey);
        Reject(sample, envelope => envelope.PublicKey = ByteString.CopyFrom(envelope.PublicKey.Span[1..]),
            ProvisioningError.MalformedPublicKey);
        Reject(sample, envelope => envelope.Body = ByteString.Empty, ProvisioningError.MalformedBody);
        Reject(sample, envelope => envelope.Body = ByteString.CopyFrom(envelope.Body.Span[..48]),
            ProvisioningError.MalformedBody);
        Reject(sample, envelope => envelope.Body = Flip(envelope.Body, 0), ProvisioningError.InvalidBodyVersion);
        Reject(sample, envelope => envelope.PublicKey = Flip(envelope.PublicKey, 0), ProvisioningError.InvalidPublicKeyVersion);
        foreach (int offset in new[] { 1, 17, sample.Body.Length - 1 })
            Reject(sample, envelope => envelope.Body = Flip(envelope.Body, offset), ProvisioningError.InvalidMac);
        Reject(sample, envelope => envelope.PublicKey = Flip(envelope.PublicKey, 1), ProvisioningError.InvalidMac);
        byte[] lowOrder = new byte[33];
        lowOrder[0] = 5;
        Reject(sample, envelope => envelope.PublicKey = ByteString.CopyFrom(lowOrder), ProvisioningError.NonContributoryKey);

        publicKey[0] = 6;
        AssertError(ProvisioningError.InvalidPublicKeyVersion, () => ProvisioningCipherV1.Encrypt(publicKey, []));

        void Reject(ProvisionEnvelope source, Action<ProvisionEnvelope> change, ProvisioningError error)
        {
            ProvisionEnvelope changed = source.Clone();
            change(changed);
            AssertError(error, () => recipient.Decrypt(changed.ToByteArray()));
        }
    }

    /// <summary>Checks that validly authenticated v1 ciphertext still needs valid padding.</summary>
    [TestMethod]
    public void V1RejectsInvalidPadding()
    {
        PrivateKey receiverKey = PrivateKey.Generate();
        PrivateKey senderKey = PrivateKey.Generate();
        var recipient = new ProvisioningCipherV1(receiverKey);
        byte[] wire = ProvisioningCipherV1.Encrypt(senderKey, recipient.GetPublicKey(), new byte[16], []);
        ProvisionEnvelope sample = ProvisionEnvelope.Parser.ParseFrom(wire);
        byte[] body = sample.Body.ToByteArray();
        body[16] ^= 16;
        byte[] keys = HKDF.DeriveKey(HashAlgorithmName.SHA256, senderKey.CalculateAgreement(receiverKey.GetPublicKey()),
            64, info: "TextSecure Provisioning Message"u8.ToArray());
        HMACSHA256.HashData(keys.AsSpan(32), body.AsSpan(0, body.Length - 32), body.AsSpan(^32));
        sample.Body = ByteString.CopyFrom(body);
        AssertError(ProvisioningError.InvalidPadding, () => recipient.Decrypt(sample.ToByteArray()));
    }

    /// <summary>Checks malformed keys, tampering, parameter separation and one-use receive state.</summary>
    [TestMethod]
    public void V2RejectsInvalidInputs()
    {
        Assert.AreEqual(ProvisioningType.Link, Enum.Parse<ProvisioningType>("0"));
        Assert.AreEqual(ProvisioningType.Rereg, Enum.Parse<ProvisioningType>("1"));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => ProvisioningCipherV2.Generate((ProvisioningType)2));
        byte[] ikm = RandomNumberGenerator.GetBytes(64);
        byte[] psk = RandomNumberGenerator.GetBytes(32);
        using var reference = new ProvisioningCipherV2(ikm, psk, ProvisioningType.Link);
        byte[] key = reference.GetPublicKey();
        EncryptedProvisioningMessage sent = ProvisioningCipherV2.Encrypt(key, psk, "hello"u8, ProvisioningType.Link);
        ProvisionEnvelope envelope = ProvisionEnvelope.Parser.ParseFrom(sent.Envelope);

        byte[] invalidPoint = key.ToArray();
        invalidPoint[1568] = 2;
        AssertError(ProvisioningError.MalformedPublicKey, () => ProvisioningCipherV2.Encrypt(invalidPoint, psk, [], ProvisioningType.Link));
        invalidPoint = key.ToArray();
        invalidPoint.AsSpan(1569).Clear();
        AssertError(ProvisioningError.MalformedPublicKey, () => ProvisioningCipherV2.Encrypt(invalidPoint, psk, [], ProvisioningType.Link));
        byte[] invalidKem = key.ToArray();
        invalidKem[0] = invalidKem[1] = 0xff;
        AssertError(ProvisioningError.MalformedPublicKey, () => ProvisioningCipherV2.Encrypt(invalidKem, psk, [], ProvisioningType.Link));

        Reject(ProvisioningError.InvalidProtobuf, [0xff]);
        Change(ProvisioningError.MalformedPublicKey, sample => sample.EncappedKeyV2 = ByteString.Empty);
        Change(ProvisioningError.MalformedPublicKey, sample => sample.EncappedKeyV2 = ByteString.CopyFrom(sample.EncappedKeyV2.Span[1..]));
        Change(ProvisioningError.InvalidHpkeSealedMessage, sample => sample.Body = ByteString.Empty);
        Change(ProvisioningError.InvalidHpkeSealedMessage, sample => sample.Body = Flip(sample.Body, 0));
        Change(ProvisioningError.InvalidHpkeSealedMessage, sample => sample.Body = Flip(sample.Body, sample.Body.Length - 1));
        Change(ProvisioningError.InvalidHpkeSealedMessage, sample => sample.EncappedKeyV2 = Flip(sample.EncappedKeyV2, 0));
        Change(ProvisioningError.InvalidHpkeSealedMessage, sample => sample.EncappedKeyV2 = Flip(sample.EncappedKeyV2, 1568));
        Reject(ProvisioningError.InvalidHpkeSealedMessage, sent.Envelope, type: ProvisioningType.Rereg);
        Reject(ProvisioningError.InvalidHpkeSealedMessage, sent.Envelope, wrongPsk: RandomNumberGenerator.GetBytes(32));
        using var wrongRecipient = ProvisioningCipherV2.Generate(ProvisioningType.Link);
        AssertError(ProvisioningError.InvalidHpkeSealedMessage, () => wrongRecipient.Decrypt(sent.Envelope));

        EncryptedProvisioningMessage again = ProvisioningCipherV2.Encrypt(key, psk, "hello"u8, ProvisioningType.Link);
        Assert.IsFalse(sent.ProvisionTimeSecret.SequenceEqual(again.ProvisionTimeSecret));
        Assert.IsFalse(sent.SecondaryUid.SequenceEqual(again.SecondaryUid));
        Assert.IsFalse(key.SequenceEqual(wrongRecipient.GetPublicKey()));
        Assert.IsFalse(ProvisioningCipherV2.PublicKeyHashMatches(wrongRecipient.GetPublicKey(), reference.GetPublicKeyHash()));

        void Change(ProvisioningError error, Action<ProvisionEnvelope> change)
        {
            ProvisionEnvelope sample = envelope.Clone();
            change(sample);
            Reject(error, sample.ToByteArray());
        }

        void Reject(ProvisioningError error, byte[] wire, ProvisioningType type = ProvisioningType.Link, byte[]? wrongPsk = null)
        {
            using var receiver = new ProvisioningCipherV2(ikm, wrongPsk ?? psk, type);
            AssertError(error, () => receiver.Decrypt(wire));
            Assert.ThrowsExactly<ObjectDisposedException>(() => receiver.GetPresharedKey());
        }
    }

    private static void AssertError(ProvisioningError error, Action action) =>
        Assert.AreEqual(error, Assert.ThrowsExactly<ProvisioningException>(action).Error);

    private static ByteString Flip(ByteString value, int offset)
    {
        byte[] changed = value.ToByteArray();
        changed[offset] ^= 1;
        return ByteString.CopyFrom(changed);
    }

    private static byte[] Hex(JsonElement vector, string key) => Convert.FromHexString(vector.GetProperty(key).GetString()!);

    private static IEnumerable<object[]> ReadVectors(string file)
    {
        using Stream stream = typeof(ProvisioningTests).Assembly.GetManifestResourceStream($"Provisioning.{file}.jsonl")!;
        using var reader = new StreamReader(stream);
        while (reader.ReadLine() is { } line)
        {
            using JsonDocument document = JsonDocument.Parse(line);
            yield return [document.RootElement.Clone()];
        }
    }
}
