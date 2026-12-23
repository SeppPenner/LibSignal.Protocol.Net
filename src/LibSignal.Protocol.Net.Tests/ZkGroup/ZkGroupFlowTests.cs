// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/tests/receipt_flow.rs, rust/zkgroup/tests/backup_auth_flow.rs, rust/zkgroup/tests/call_link_flow.rs, rust/zkgroup/tests/group_send_endorsements.rs, rust/zkgroup/src/api/backups/auth_credential.rs and rust/zkgroup/src/api/donations/donation_permit.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using LibSignal.AccountKeys;
using LibSignal.Core;
using LibSignal.ZkCredential;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.ZkGroup.Tests;

/// <summary>Exercises the Rust credential flow fixtures and rejection boundaries in managed code.</summary>
[TestClass]
public sealed class ZkGroupFlowTests
{
    private const ulong Day = 86400;
    private const ulong Timestamp = 1681344000;
    private static readonly Aci Account = new(new Guid("c0fc16e4-bae5-4343-9f0d-e7ecf4251343"));

    /// <summary>Round-trips the public receipt flow and rejects a modified receipt level.</summary>
    [TestMethod]
    public void ReceiptFlow()
    {
        var server = ServerSecretParams.Generate(Fill(0x42));
        var serial = Fill(0x84, 16);
        var context = ReceiptCredentialRequestContext.Create(serial, Fill(0x43));
        const ulong expiration = 31337 * Day;
        var response = context.Request.Issue(server, expiration, 3, Fill(0x44));
        var publicParams = server.GetPublicParams();
        var credential = context.Receive(publicParams, response);
        var presentation = credential.Present(publicParams, Fill(0x45));

        Assert.HasCount(177, context.Serialize());
        Assert.HasCount(97, context.Request.Serialize());
        Assert.HasCount(409, response.Serialize());
        Assert.HasCount(129, credential.Serialize());
        Assert.HasCount(329, presentation.Serialize());
        Assert.IsTrue(presentation.Verify(server));
        CollectionAssert.AreEqual(serial, presentation.GetSerial());

        var stored = presentation.Serialize();
        stored[^17]++;
        Assert.IsFalse(ReceiptCredentialPresentation.Deserialize(stored).Verify(server));
        var unaligned = context.Request.Issue(server, expiration + 1, 3, Fill(0x54));
        Assert.ThrowsExactly<CryptographicException>(() => context.Receive(publicParams, unaligned));
    }

    /// <summary>Tests the upstream backup flow and verifies entitlement, identifier and day binding.</summary>
    [TestMethod]
    [DataRow(CredentialMode.Legacy)]
    [DataRow(CredentialMode.Standard)]
    public void BackupFlow(CredentialMode mode)
    {
        var key = new BackupKey(Fill(0x46));
        var context = BackupAuthCredentialRequestContext.Create(key, Account);
        var server = GenericServerSecretParams.Generate(Fill(0x43), mode);
        var publicParams = server.GetPublicParams();
        var issued = context.Request.Issue(server, Timestamp, BackupLevel.Free, BackupCredentialType.Messages, Fill(0x44));
        var credential = context.Receive(issued, publicParams, Timestamp, BackupCredentialType.Messages);
        var presentation = credential.Present(publicParams, Fill(0x45));
        Assert.AreEqual(BackupLevel.Free, credential.Level);
        Assert.AreEqual(BackupCredentialType.Messages, credential.Type);
        Assert.IsTrue(presentation.Verify(server, Timestamp - Day));
        Assert.IsTrue(presentation.Verify(server, Timestamp + 2 * Day));
        Assert.IsFalse(presentation.Verify(server, Timestamp - Day - 1));
        Assert.IsFalse(presentation.Verify(server, Timestamp + 2 * Day + 1));

        var changedId = presentation.Serialize();
        changedId[^1] ^= 1;
        Assert.IsFalse(BackupAuthCredentialPresentation.Deserialize(changedId).Verify(server, Timestamp));

        var changedLevel = presentation.Serialize();
        BinaryPrimitives.WriteUInt64LittleEndian(changedLevel.AsSpan(1), (ulong)BackupLevel.Paid);
        Assert.IsFalse(BackupAuthCredentialPresentation.Deserialize(changedLevel).Verify(server, Timestamp));
        BinaryPrimitives.WriteUInt64LittleEndian(changedLevel.AsSpan(1), (ulong)BackupLevel.Paid + 256);
        Assert.ThrowsExactly<FormatException>(() => BackupAuthCredentialPresentation.Deserialize(changedLevel));

        var changedTime = presentation.Serialize();
        BinaryPrimitives.WriteUInt64LittleEndian(changedTime.AsSpan(17), Timestamp + Day);
        Assert.IsFalse(BackupAuthCredentialPresentation.Deserialize(changedTime).Verify(server, Timestamp));
        Assert.ThrowsExactly<CryptographicException>(() =>
            context.Receive(issued, publicParams, Timestamp + Day, BackupCredentialType.Messages));
        Assert.ThrowsExactly<CryptographicException>(() =>
            context.Receive(issued, publicParams, Timestamp, BackupCredentialType.Media));
        var unaligned = context.Request.Issue(server, Timestamp + 1, BackupLevel.Free, BackupCredentialType.Messages, Fill(0x54));
        Assert.ThrowsExactly<CryptographicException>(() =>
            context.Receive(unaligned, publicParams, Timestamp + 1, BackupCredentialType.Messages));
    }

    /// <summary>Only accepts issuance timestamps within one UTC day of the client's current day.</summary>
    [TestMethod]
    [DataRow(-2, 0, false)]
    [DataRow(-2, 12, false)]
    [DataRow(-1, 12, true)]
    [DataRow(0, 12, true)]
    [DataRow(1, 12, true)]
    [DataRow(2, 12, false)]
    [DataRow(-19459, 12, false)]
    public void CallLinkTimestampRecency(int dayOffset, int hour, bool allowed)
    {
        var server = GenericServerSecretParams.Generate(Fill(0xa0));
        var context = CreateCallLinkCredentialRequestContext.Create("room"u8, Fill(0xa1));
        ulong issuedDay = (ulong)((long)(Timestamp / Day) + dayOffset);
        var issued = context.Request.Issue(Account, issuedDay * Day, server, Fill(0xa2));
        var publicParams = server.GetPublicParams();
        ulong now = Timestamp + 3600UL * (ulong)hour;
        if (allowed)
            Assert.IsNotNull(context.Receive(issued, Account, publicParams, now));
        else
            Assert.ThrowsExactly<CryptographicException>(() => context.Receive(issued, Account, publicParams, now));
    }

    /// <summary>Checks day alignment, the root-key prefix, and legacy versus standard parameter selection.</summary>
    [TestMethod]
    public void CallLinkVersionAndGranularity()
    {
        var link = CallLinkSecretParams.DeriveFromRootKey("0123456789012345"u8);
        CollectionAssert.AreEqual(link.Serialize(), CallLinkSecretParams.DeriveFromRootKey("012345678901234512345"u8).Serialize());
        var legacy = GenericServerSecretParams.Generate(Fill(0x42), CredentialMode.Legacy);
        var standard = GenericServerSecretParams.Generate(Fill(0x42));
        var requestContext = CreateCallLinkCredentialRequestContext.Create("room"u8, Fill(0x43));
        var created = requestContext.Request.Issue(Account, Timestamp + 1, standard, Fill(0x44));
        Assert.ThrowsExactly<CryptographicException>(() => requestContext.Receive(created, Account, standard.GetPublicParams(), Timestamp));
        var auth = CallLinkAuthCredentialResponse.Issue(Account, Timestamp + 1, standard, Fill(0x45));
        Assert.ThrowsExactly<CryptographicException>(() => auth.Receive(Account, Timestamp + 1, standard.GetPublicParams()));

        auth = CallLinkAuthCredentialResponse.Issue(Account, Timestamp, standard, Fill(0x46));
        Assert.ThrowsExactly<CryptographicException>(() => auth.Receive(Account, Timestamp, legacy.GetPublicParams()));
        var credential = auth.Receive(Account, Timestamp, standard.GetPublicParams());
        var proof = credential.Present(Account, Timestamp, standard.GetPublicParams(), link, Fill(0x47));
        Assert.IsFalse(proof.Verify(legacy, link.GetPublicParams(), Timestamp));
        Assert.IsTrue(proof.VerifyAgainstAppropriateParams(legacy, standard, link.GetPublicParams(), Timestamp));
    }

    /// <summary>A one-member endorsement batch can be issued and received and yields an empty-recipient token.</summary>
    [TestMethod]
    public void SingleMemberEndorsement()
    {
        var group = GroupSecretParams.Generate(Fill(0x43));
        var server = ServerSecretParams.Generate(Fill(0x44));
        var local = Account.ToServiceId();
        var key = GroupSendDerivedKeyPair.ForExpiration(Timestamp + Day, server);
        var issued = GroupSendEndorsementsResponse.Issue([group.EncryptServiceId(local)], key, Fill(0x45));
        var root = server.GetPublicParams().GetEndorsementPublicKey();
        var endorsements = issued.ReceiveWithServiceIds([local], group, root, Timestamp);
        Assert.HasCount(1, endorsements);
        var empty = GroupSendEndorsement.Combine(endorsements).Remove(endorsements[0]);
        Assert.IsTrue(empty.ToToken(group).ToFullToken(issued.Expiration).Verify([], key, Timestamp));
    }

    /// <summary>Clients reject an unaligned, near-term, past, or far-future endorsement expiration.</summary>
    [TestMethod]
    [DataRow(0)]
    [DataRow(-86400)]
    [DataRow(1)]
    [DataRow(691200)]
    [DataRow(86400000)]
    public void InvalidEndorsementExpiration(int offset)
    {
        var group = GroupSecretParams.Generate(Fill(0x43));
        var server = ServerSecretParams.Generate(Fill(0x44));
        var local = Account.ToServiceId();
        var key = GroupSendDerivedKeyPair.ForExpiration((ulong)((long)Timestamp + offset), server);
        var issued = GroupSendEndorsementsResponse.Issue([group.EncryptServiceId(local)], key, Fill(0x45));
        Assert.ThrowsExactly<CryptographicException>(() => issued.ReceiveWithServiceIds([local], group,
            server.GetPublicParams().GetEndorsementPublicKey(), Timestamp));
    }

    /// <summary>Permits authenticate their nonces and expiration and are checked with the selected key.</summary>
    [TestMethod]
    public void DonationPermitBinding()
    {
        var server = ServerSecretParams.Generate(Fill(0x44));
        var context = DonationPermitRequestContext.Create(2, Fill(0x45));
        ulong expiration = DonationPermitResponse.DefaultExpiration(Timestamp);
        var root = server.GetPublicParams().GetEndorsementPublicKey();
        var key = DonationPermitDerivedKeyPair.ForExpiration(expiration, server);
        var response = DonationPermitResponse.Issue(context.Request, key, Fill(0x46));
        var permits = context.Receive(response, root, Timestamp);
        Assert.HasCount(2, permits);

        var permit = permits[0];
        var bytes = permit.Serialize();
        bytes[9] ^= 1;
        Assert.IsFalse(DonationPermit.Deserialize(bytes).Verify(key, Timestamp));
        var otherKey = DonationPermitDerivedKeyPair.ForExpiration(expiration, ServerSecretParams.Generate(Fill(0x47)));
        Assert.IsFalse(permit.Verify(otherKey, Timestamp));
        Assert.IsFalse(permit.Verify(key, expiration));

        var unalignedKey = DonationPermitDerivedKeyPair.ForExpiration(expiration + 1, server);
        var unaligned = DonationPermitResponse.Issue(context.Request, unalignedKey, Fill(0x48));
        Assert.ThrowsExactly<CryptographicException>(() => context.Receive(unaligned, root, Timestamp));
    }

    private static byte[] Fill(byte value, int length = 32)
    {
        var result = new byte[length];
        Array.Fill(result, value);
        return result;
    }
}
