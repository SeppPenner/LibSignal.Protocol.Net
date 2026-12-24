// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/internal/crypto/SecondaryProvisioningCipherTest.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using Google.Protobuf;
using LibSignal.Protocol;
using LibSignal.Provisioning;
using LibSignal.Service.Crypto;
using LibSignal.Service.Proto.Provisioning;
using LibSignal.Service.Proto.Registration;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the typed device provisioning wrappers.</summary>
[TestClass]
public sealed class ServiceProvisioningTests
{
    /// <summary>Authenticates and decodes a linking payload with its identity and profile keys.</summary>
    [TestMethod]
    public void Link()
    {
        var state = SecondaryProvisioningCipher.Generate();
        var key = IdentityKeyPair.Generate();
        string aci = "d286f8ef-2a15-4f07-971a-fc6688af7223";
        var message = new ProvisionMessage
        {
            Aci = aci,
            AciBinary = ByteString.CopyFrom(Guid.Parse(aci).ToByteArray(bigEndian: true)),
            AciIdentityKeyPublic = ByteString.CopyFrom(key.PublicKey.Serialize()),
            AciIdentityKeyPrivate = ByteString.CopyFrom(key.PrivateKey.Serialize()),
            ProfileKey = ByteString.CopyFrom(ProfileKey.Generate().Serialize()),
            Number = "+14045555555",
            ProvisioningCode = "code",
            ProvisioningVersion = (uint)ProvisioningVersion.Current,
            ReadReceipts = true
        };
        Assert.AreEqual(message, state.DecryptProvisionEnvelope(PrimaryProvisioningCipher.Encrypt(state.GetPublicKey(), message)));
    }

    /// <summary>Authenticates and decodes registration data to its typed protobuf.</summary>
    [TestMethod]
    public void Registration()
    {
        var state = SecondaryProvisioningCipher.Generate();
        var message = new RegistrationProvisionMessage
        {
            E164 = "+14045555555",
            Aci = ByteString.CopyFrom(Guid.Parse("ee5c9b12-cea4-4a0f-87fd-4866ef05ae1b").ToByteArray(bigEndian: true)),
            AccountEntropyPool = new string('a', 64),
            RestoreMethodToken = "token"
        };
        Assert.AreEqual(message, state.DecryptRegistrationProvisionEnvelope(PrimaryProvisioningCipher.Encrypt(state.GetPublicKey(), message)));
    }

    /// <summary>Rejects both incorrect public key lengths and incorrect type bytes.</summary>
    [TestMethod]
    [DataRow(32)]
    [DataRow(33)]
    public void InvalidPublicKey(int length) => Assert.ThrowsExactly<ProvisioningException>(() =>
        PrimaryProvisioningCipher.Encrypt(new byte[length], new ProvisionMessage { ProvisioningCode = "code" }));
}
