// SPDX-License-Identifier: AGPL-3.0-only
// Exercises the number-change flow from app/src/main/java/org/thoughtcrime/securesms/components/settings/app/changenumber/ChangeNumberRepository.kt
// and migrations/FixChangeNumberErrorMigrationJob.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Core;
using LibSignal.Net;
using LibSignal.Service;
using LibSignal.Service.Account;
using LibSignal.Service.Registration;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Exercises the authenticated number-change workflow with in-process account results.</summary>
[TestClass]
public sealed class NumberChangeWorkflowTests
{
    private static readonly Aci Account = new(Guid.Parse("00000000-0000-4000-8000-000000000001"));
    private static readonly Pni Previous = new(Guid.Parse("00000000-0000-4000-8000-000000000002"));
    private static readonly Pni Replacement = new(Guid.Parse("00000000-0000-4000-8000-000000000003"));
    private static readonly E164 OldNumber = E164.Parse("+12025550123");
    private static readonly E164 NewNumber = E164.Parse("+12025550124");

    /// <summary>Retries a device mismatch with new saved keys and commits the successful attempt.</summary>
    [TestMethod]
    [DataRow(409)]
    [DataRow(410)]
    public async Task RepairsDevicesBeforeRetry(int status)
    {
        var storage = new LocalChanges();
        var workflow = new NumberChangeWorkflow(storage, _ => throw new AssertFailedException("Unexpected account lookup."),
            (_, _) => throw new AssertFailedException("Unexpected identity lookup."));
        IdentityKey? rejected = null;
        int repairs = 0;
        var change = await workflow.ChangeAsync(Account, Previous, OldNumber, NewNumber, _ => Task.FromResult(Prepare()),
            (request, _) =>
            {
                Assert.AreEqual(request.PniIdentityKey, storage.Pending?.LocalIdentity.Identity.IdentityKey);
                if (rejected is null)
                {
                    rejected = request.PniIdentityKey;
                    throw AccountStatusException.ForNumberChange(new ChatResponse(status, null, [],
                        """{"missingDevices":[3],"extraDevices":[2],"staleDevices":[4]}"""u8.ToArray()));
                }
                Assert.AreNotEqual(rejected, request.PniIdentityKey);
                return Task.FromResult(new VerifyAccountResponse(Account.Uuid, Replacement.Uuid, true, NewNumber.ToString(), false));
            }, (failure, _) =>
            {
                repairs++;
                if (status == 409)
                {
                    CollectionAssert.AreEqual(new[] { 3 }, failure.MismatchedDevices?.MissingDevices?.ToArray());
                    CollectionAssert.AreEqual(new[] { 2 }, failure.MismatchedDevices?.ExtraDevices?.ToArray());
                }
                else
                {
                    CollectionAssert.AreEqual(new[] { 4 }, failure.StaleDevices?.StaleDevices?.ToArray());
                }
                return Task.CompletedTask;
            }, default);

        Assert.AreEqual(1, repairs);
        Assert.AreEqual(2, storage.PendingWrites);
        Assert.AreEqual(change, storage.Committed);
        Assert.IsNull(storage.Pending);
        var aciStore = new InMemorySignalServiceAccountDataStore(IdentityKeyPair.Generate(), 42);
        var installed = await change.CreateInMemoryStoresAsync(new InMemorySignalServiceDataStore(Account, aciStore));
        Assert.AreSame(aciStore, installed.AciStore);
        Assert.AreEqual(Replacement, installed.Pni);
        var phone = installed.PniStore!;
        Assert.AreEqual(change.SignedPreKey.PublicKey, (await phone.GetSignedPreKeyAsync(change.SignedPreKey.Id)).PublicKey);
        Assert.AreEqual(change.LastResortPreKey!.PublicKey, (await phone.GetKyberPreKeyAsync(change.LastResortPreKey.Id)).PublicKey);
    }

    /// <summary>Confirms a lost response and verifies the registered identity key before installing local keys.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ChecksIdentityAfterAmbiguousResponse(bool matches)
    {
        var storage = new LocalChanges();
        var workflow = new NumberChangeWorkflow(storage, _ => Task.FromResult(WhoAmI(Replacement, NewNumber)),
            (pni, _) =>
            {
                Assert.AreEqual(Replacement, pni);
                return Task.FromResult(matches ? storage.Pending!.LocalIdentity.Identity.IdentityKey : IdentityKeyPair.Generate().IdentityKey);
            });
        var attempt = workflow.ChangeAsync(Account, Previous, OldNumber, NewNumber, _ => Task.FromResult(Prepare()),
            (_, _) => throw new IOException("Response lost."),
            (_, _) => throw new AssertFailedException("Unexpected device repair."), default);

        if (matches)
        {
            Assert.AreEqual(Replacement, (await attempt).Pni);
            Assert.IsNotNull(storage.Committed);
            Assert.IsNull(storage.Pending);
        }
        else
        {
            await Assert.ThrowsExactlyAsync<MalformedServiceResponseException>(() => attempt);
            Assert.IsNull(storage.Committed);
            Assert.IsNotNull(storage.Pending);
        }
    }

    /// <summary>Keeps private identity material when a lost response precedes a late registration change.</summary>
    [TestMethod]
    public async Task KeepsPendingNumberChangeWhileOldNumberIsReported()
    {
        var storage = new LocalChanges();
        var prepared = Prepare();
        bool applied = false;
        var workflow = new NumberChangeWorkflow(storage,
            _ => Task.FromResult(applied ? WhoAmI(Replacement, NewNumber) : WhoAmI(Previous, OldNumber)),
            (_, _) => Task.FromResult(prepared.LocalIdentity.Identity.IdentityKey));
        var lost = new IOException("Response lost.");
        Assert.AreSame(lost, await Assert.ThrowsExactlyAsync<IOException>(() => workflow.ChangeAsync(
            Account, Previous, OldNumber, NewNumber, _ => Task.FromResult(prepared),
            (_, _) => throw lost, (_, _) => throw new AssertFailedException("Unexpected repair."), default)));
        Assert.AreEqual(prepared.LocalIdentity, storage.Pending?.LocalIdentity);
        Assert.IsNull(storage.Committed);
        applied = true;
        Assert.AreEqual(Replacement, (await workflow.ReconcileAsync(default))!.Pni);
        Assert.IsNull(storage.Pending);
    }

    /// <summary>Reloads the saved attempt after a restart and clears it when the old number and PNI are confirmed.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ReconcilesSavedAttempt(bool applied)
    {
        var storage = new LocalChanges();
        var prepared = Prepare();
        await storage.SavePendingAsync(new(Account, Previous, OldNumber, NewNumber, prepared.LocalIdentity), default);
        var workflow = new NumberChangeWorkflow(storage,
            _ => Task.FromResult(applied ? WhoAmI(Replacement, NewNumber) : WhoAmI(Previous, OldNumber)),
            (_, _) => applied ? Task.FromResult(prepared.LocalIdentity.Identity.IdentityKey)
                : throw new AssertFailedException("Unexpected identity lookup."));

        var result = await workflow.ReconcileAsync(default);
        Assert.AreEqual(applied, result is not null);
        Assert.IsNull(storage.Pending);
        Assert.AreEqual(result, storage.Committed);
    }

    /// <summary>Preserves the pending state while an unexpected account or inconsistent identity is reported.</summary>
    [TestMethod]
    public async Task RejectsWrongAccount()
    {
        var storage = new LocalChanges();
        await storage.SavePendingAsync(new(Account, Previous, OldNumber, NewNumber, Prepare().LocalIdentity), default);
        var workflow = new NumberChangeWorkflow(storage,
            _ => Task.FromResult(WhoAmI(Replacement, NewNumber) with { Aci = Guid.Empty }),
            (_, _) => throw new AssertFailedException("Unexpected identity lookup."));
        await Assert.ThrowsExactlyAsync<MalformedServiceResponseException>(() => workflow.ReconcileAsync(default));
        Assert.IsNotNull(storage.Pending);
        Assert.IsNull(storage.Committed);
    }

    private static WhoAmIResponse WhoAmI(Pni pni, E164 number) => new(Account.Uuid, pni.Uuid, number.ToString(), null, null);

    private static PreparedNumberChange Prepare()
    {
        var identity = PreparedDeviceIdentity.Generate();
        return new(new ChangePhoneNumberRequest(NewNumber, identity.Identity.IdentityKey, [], new Dictionary<string, SignedPreKeyRecord>(),
            new Dictionary<string, KyberPreKeyRecord>(), new Dictionary<string, uint>(), SessionId: "session"), identity);
    }

    private sealed class LocalChanges : INumberChangeStore
    {
        internal PendingNumberChange? Pending { get; private set; }
        internal ConfirmedNumberChange? Committed { get; private set; }
        internal int PendingWrites { get; private set; }

        Task<PendingNumberChange?> INumberChangeStore.LoadPendingAsync(CancellationToken cancellationToken) => Task.FromResult(Pending);

        public Task SavePendingAsync(PendingNumberChange? pending, CancellationToken cancellationToken)
        {
            PendingWrites++;
            Pending = pending;
            return Task.CompletedTask;
        }

        Task INumberChangeStore.CommitAsync(ConfirmedNumberChange change, CancellationToken cancellationToken)
        {
            Committed = change;
            Pending = null;
            return Task.CompletedTask;
        }
    }
}
