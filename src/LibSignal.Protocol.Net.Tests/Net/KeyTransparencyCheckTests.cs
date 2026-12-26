// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/api/keytrans/monitor_and_search.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.KeyTrans;
using LibSignal.KeyTrans.Proto;
using LibSignal.Net;
using LibSignal.Protocol.Net.Tests.KeyTrans;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises key transparency check planning with previously authenticated fixture state.</summary>
[TestClass]
public sealed class KeyTransparencyCheckTests
{
    private static readonly Aci AccountId = new(Guid.Parse("90c979fd-eab4-4a08-b6da-69dedeab9b29"));
    private static readonly PublicKey Identity = PublicKey.Deserialize(
        Convert.FromHexString("05cdcbb178067f0ddfd258bb21d006e0aa9c7ab132d9fb5e8b027de07d947f9d0c"));
    private static readonly KeyTransparencyPhone Phone = new(E164.Parse("+18005550100"),
        Convert.FromHexString("108d84b71be307bdf101e380a1d7f2a2"));
    private static readonly ReadOnlyMemory<byte> Username =
        Convert.FromHexString("dc711808c2cf66d5e6a33ce41f27d69d942d2e1ff4db22d39b42d2eff8d09746");
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeMilliseconds(1775843959000);

    /// <summary>Checks all 25 combinations of absent, new, dropped, changed and unchanged identifiers.</summary>
    [TestMethod]
    [DynamicData(nameof(OptionalIdentifierCases))]
    public async Task OriginalOptionalIdentifierPlan(string phoneChange, string usernameChange)
    {
        var calls = new Queries();
        var previous = calls.Original with
        {
            Phone = HasStored(phoneChange) ? calls.Original.Phone : null,
            UsernameHash = HasStored(usernameChange) ? calls.Original.UsernameHash : null,
        };
        KeyTransparencyPhone? phone = phoneChange switch
        {
            "unset" or "dropped" => null,
            "changed" => Phone with { Number = E164.Parse("+18005550199") },
            _ => Phone,
        };
        ReadOnlyMemory<byte>? username = usernameChange switch
        {
            "unset" or "dropped" => (ReadOnlyMemory<byte>?)null,
            "changed" => new ReadOnlyMemory<byte>([42]),
            _ => Username,
        };
        var monitored = previous with
        {
            Phone = phoneChange == "unchanged" ? previous.Phone : null,
            UsernameHash = usernameChange == "unchanged" ? previous.UsernameHash : null,
        };
        calls.Monitor = (_, _, _) => monitored;
        calls.Search = (_, _, _) => new(calls.Original with { Phone = null, UsernameHash = null }, false, false);
        var (result, _) = await calls.CheckAsync(previous, phone, username);

        Assert.AreEqual(monitored, calls.MonitorState);
        Assert.AreEqual(phoneChange == "unchanged" ? Phone.Number : (E164?)null, calls.MonitoredPhone);
        Assert.AreEqual(usernameChange == "unchanged" ? Username : (ReadOnlyMemory<byte>?)null, calls.MonitoredUsername);
        bool searchPhone = phoneChange is "changed" or "introduced";
        bool searchUsername = usernameChange is "changed" or "introduced";
        if (searchPhone || searchUsername)
        {
            CollectionAssert.AreEqual(new[] { "monitor", "search" }, calls.Order);
            Assert.AreEqual(monitored, calls.SearchState);
            Assert.AreEqual(searchPhone ? phone : null, calls.SearchedPhone);
            Assert.AreEqual(searchUsername ? username : null, calls.SearchedUsername);
        }
        else
        {
            CollectionAssert.AreEqual(new[] { "monitor" }, calls.Order);
        }
        Assert.AreEqual(monitored, result.Account);
    }

    /// <summary>Returns the Cartesian product of both identifier update sets.</summary>
    public static IEnumerable<object[]> OptionalIdentifierCases()
    {
        string[] updates = ["unset", "introduced", "dropped", "changed", "unchanged"];
        return from phone in updates from username in updates select new object[] { phone, username };
    }

    /// <summary>Starts a fresh search when no state exists or the stored ACI differs.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalFreshSearchPlan(bool wrongAci)
    {
        var calls = new Queries();
        var previous = wrongAci
            ? calls.Original with { Aci = Modify(calls.Original.Aci, value => value.SearchKey = ByteString.Empty) }
            : null;
        calls.Search = (_, _, _) => new(calls.Original, false, false);
        var (result, _) = await calls.CheckAsync(previous, Phone, Username);
        CollectionAssert.AreEqual(new[] { "search" }, calls.Order);
        Assert.IsNull(calls.SearchState);
        Assert.AreEqual(Phone, calls.SearchedPhone);
        Assert.AreEqual(Username, calls.SearchedUsername);
        Assert.AreSame(calls.Original, result.Account);
    }

    /// <summary>Returns both original outcomes of a search-only check with no optional keys.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalSearchOnlyResult(bool succeeds)
    {
        var calls = new Queries();
        var failure = new KeyTransparencyException("Expected test failure.");
        calls.Search = (_, _, _) => succeeds ? new(calls.Original, false, false) : throw failure;
        if (succeeds)
        {
            var (result, _) = await calls.CheckAsync();
            Assert.AreSame(calls.Original, result.Account);
        }
        else
        {
            Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() => calls.CheckAsync()));
        }
        CollectionAssert.AreEqual(new[] { "search" }, calls.Order);
        Assert.IsNull(calls.SearchedPhone);
        Assert.IsNull(calls.SearchedUsername);
    }

    /// <summary>Propagates the exact monitor or search error at each stage of the check.</summary>
    [TestMethod]
    [DataRow("monitor")]
    [DataRow("new username")]
    [DataRow("new version")]
    public async Task OriginalMonitorAndSearchFailures(string failingStep)
    {
        var calls = new Queries();
        var failure = new KeyTransparencyException("Expected test failure.");
        calls.Monitor = (state, _, _) => failingStep switch
        {
            "monitor" => throw failure,
            "new version" => state with { Aci = Bump(state.Aci) },
            _ => state,
        };
        calls.Search = (_, _, _) => throw failure;
        var previous = calls.Original with { UsernameHash = null };
        Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() =>
            calls.CheckAsync(previous, username: failingStep == "new username" ? Username : (ReadOnlyMemory<byte>?)null)));
        CollectionAssert.AreEqual(failingStep == "monitor" ? new[] { "monitor" } : new[] { "monitor", "search" }, calls.Order);
    }

    /// <summary>Searches all requested identifiers after any of the three versions advances.</summary>
    [TestMethod]
    [DataRow("ACI")]
    [DataRow("phone")]
    [DataRow("username")]
    public async Task OriginalContactVersionChange(string field)
    {
        var calls = new Queries();
        var monitored = Bump(calls.Original, field);
        calls.Monitor = (_, _, _) => monitored;
        calls.Search = (_, _, _) => new(calls.Original, false, false);

        var (result, _) = await calls.CheckAsync(calls.Original, Phone, Username);

        CollectionAssert.AreEqual(new[] { "monitor", "search" }, calls.Order);
        Assert.AreEqual(Phone, calls.SearchedPhone);
        Assert.AreEqual(Username, calls.SearchedUsername);
        Assert.AreEqual(monitored, calls.SearchState);
        Assert.AreEqual(calls.Original, result.Account);
    }

    /// <summary>Rejects any version change during a self-check before starting an identifier search.</summary>
    [TestMethod]
    [DataRow("ACI", true)]
    [DataRow("ACI", false)]
    [DataRow("phone", true)]
    [DataRow("username", true)]
    public async Task OriginalSelfVersionChange(string field, bool discoverable)
    {
        var calls = new Queries { Monitor = (state, _, _) => Bump(state, field) };
        var error = await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() =>
            calls.CheckAsync(calls.Original, Phone, Username, selfCheck: true, discoverable: discoverable));
        Assert.AreEqual("A key version changed during self-monitoring.", error.Message);
        CollectionAssert.AreEqual(new[] { "monitor" }, calls.Order);
    }

    /// <summary>Rejects monitor output that decreases any confirmed mapping version.</summary>
    [TestMethod]
    [DataRow("ACI")]
    [DataRow("phone")]
    [DataRow("username")]
    public async Task RejectsDecreasedVersion(string field)
    {
        var calls = new Queries();
        calls.Monitor = (_, _, _) => calls.Original;
        var error = await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() =>
            calls.CheckAsync(Bump(calls.Original, field), Phone, Username));
        Assert.AreEqual("A monitored key version decreased.", error.Message);
        CollectionAssert.AreEqual(new[] { "monitor" }, calls.Order);
    }

    /// <summary>Preserves the stored phone field omitted by a monitor-only result and updates the other fields.</summary>
    [TestMethod]
    public async Task OriginalMonitorPreservesUnreturnedState()
    {
        var calls = new Queries();
        var earlier = calls.Original with
        {
            Aci = Position(calls.Original.Aci, 1111),
            Phone = Position(calls.Original.Phone!, 1111),
            UsernameHash = Position(calls.Original.UsernameHash!, 1111),
            TreeHead = Resize(calls.Original.TreeHead, 1111),
        };
        var later = calls.Original with
        {
            Aci = Position(calls.Original.Aci, 2222),
            Phone = null,
            UsernameHash = Position(calls.Original.UsernameHash!, 2222),
            TreeHead = Resize(calls.Original.TreeHead, 2222),
        };
        calls.Monitor = (_, _, _) => later;

        var result = await ChatKeyTransparency.MonitorThenSearchAsync(calls, AccountId, Identity, calls.Distinguished,
            earlier, (null, null), (null, null), false, CancellationToken.None);

        CollectionAssert.AreEqual(new[] { "monitor" }, calls.Order);
        Assert.AreEqual(2222UL, result.Account.Aci.Position);
        Assert.AreEqual(1111UL, result.Account.Phone!.Position);
        Assert.AreEqual(2222UL, result.Account.UsernameHash!.Position);
        Assert.AreEqual(2222UL, result.Account.TreeHead.Size);
    }

    /// <summary>Combines newly requested and monitored identifiers when the version changes.</summary>
    [TestMethod]
    [DataRow("ACI", false)]
    [DataRow("username", true)]
    public async Task OriginalNewPhoneAfterVersionChange(string field, bool monitorUsername)
    {
        var calls = new Queries();
        calls.Monitor = (state, _, _) => Bump(state, field);
        calls.Search = (_, _, _) => new(calls.Original, false, false);
        var previous = calls.Original with { Phone = null };
        ReadOnlyMemory<byte>? username = monitorUsername ? Username : (ReadOnlyMemory<byte>?)null;

        var (result, _) = await calls.CheckAsync(previous, Phone, username);

        CollectionAssert.AreEqual(new[] { "monitor", "search" }, calls.Order);
        Assert.IsNull(calls.MonitoredPhone);
        Assert.AreEqual(username, calls.MonitoredUsername);
        Assert.AreEqual(Phone, calls.SearchedPhone);
        Assert.AreEqual(username, calls.SearchedUsername);
        Assert.IsNotNull(result.Account.Phone);
        Assert.IsFalse(result.MissingPhone);
        Assert.IsFalse(result.MissingUsernameHash);
    }

    /// <summary>Retains the ACI from monitoring when a new phone proof is searched without a version change.</summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OriginalUpdatedPhone(bool self)
    {
        var calls = new Queries();
        var monitored = Position(calls.Original.Aci, 1111);
        var searched = Position(calls.Original.Aci, 2222);
        calls.Monitor = (state, _, _) => state with { Aci = monitored };
        calls.Search = (_, _, _) => new(calls.Original with { Aci = searched, UsernameHash = null }, false, false);
        var previous = calls.Original with { Phone = null };

        var (result, _) = await calls.CheckAsync(previous, Phone, selfCheck: self);

        CollectionAssert.AreEqual(new[] { "monitor", "search" }, calls.Order);
        Assert.AreEqual(Phone, calls.SearchedPhone);
        Assert.IsNull(calls.SearchedUsername);
        Assert.AreSame(monitored, result.Account.Aci);
        Assert.IsFalse(result.MissingPhone);
        Assert.IsFalse(result.MissingUsernameHash);
    }

    /// <summary>Retains a monitored phone proof when search supplies a newly learned username hash.</summary>
    [TestMethod]
    public async Task OriginalLearnedUsernamePreservesPhone()
    {
        var calls = new Queries();
        var previous = calls.Original with { UsernameHash = null };
        calls.Monitor = (state, _, _) => state;
        calls.Search = (_, _, _) => new(calls.Original with { Phone = null }, false, false);

        var (result, _) = await calls.CheckAsync(previous, Phone, Username);

        CollectionAssert.AreEqual(new[] { "monitor", "search" }, calls.Order);
        Assert.IsNull(calls.SearchedPhone);
        Assert.AreEqual(Username, calls.SearchedUsername);
        Assert.AreSame(previous.Phone, result.Account.Phone);
        Assert.AreSame(calls.Original.UsernameHash, result.Account.UsernameHash);
        Assert.IsFalse(result.MissingPhone);
        Assert.IsFalse(result.MissingUsernameHash);
    }

    /// <summary>Requests a phone proof in every mode and suppresses absence only for a nondiscoverable self-check.</summary>
    [TestMethod]
    [DataRow(false, true, true)]
    [DataRow(true, true, true)]
    [DataRow(true, false, false)]
    public async Task OriginalMissingPhoneByMode(bool self, bool discoverable, bool expectedMissing)
    {
        var calls = new Queries();
        calls.Search = (_, _, _) => new(calls.Original, true, false);
        var (result, _) = await calls.CheckAsync(phone: Phone, selfCheck: self, discoverable: discoverable);
        Assert.AreEqual(expectedMissing, result.MissingPhone);
        Assert.IsFalse(result.MissingUsernameHash);
        Assert.AreEqual(Phone, calls.SearchedPhone);
        Assert.IsNull(calls.SearchedUsername);
    }

    /// <summary>Checks the post-monitor search's handling of ACI data and missing mapping flags.</summary>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task OriginalSearchAfterMonitor(bool changed, bool missing)
    {
        var calls = new Queries();
        var monitored = calls.Original with { Aci = Position(calls.Original.Aci, 1111) };
        var searched = calls.Original with { Aci = Position(calls.Original.Aci, 2222) };
        calls.Search = (_, _, _) => new(searched, missing, missing);

        var result = await ChatKeyTransparency.SearchAfterMonitorAsync(calls, AccountId, Identity, calls.Distinguished,
            null, null, monitored, changed, CancellationToken.None);

        Assert.AreSame(changed ? searched.Aci : monitored.Aci, result.Account.Aci);
        Assert.AreSame(missing ? null : searched.Phone, result.Account.Phone);
        Assert.AreSame(missing ? null : searched.UsernameHash, result.Account.UsernameHash);
        Assert.AreEqual(missing, result.MissingPhone);
        Assert.AreEqual(missing, result.MissingUsernameHash);
        Assert.AreSame(monitored, calls.SearchState);
    }

    /// <summary>Returns the original post-monitor search failure unchanged.</summary>
    [TestMethod]
    public async Task OriginalPostMonitorSearchError()
    {
        var failure = new KeyTransparencyException("Expected test failure.");
        var calls = new Queries { Search = (_, _, _) => throw failure };
        Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() =>
            ChatKeyTransparency.SearchAfterMonitorAsync(calls, AccountId, Identity, calls.Distinguished, null, null,
                calls.Original, true, CancellationToken.None)));
        CollectionAssert.AreEqual(new[] { "search" }, calls.Order);
    }

    /// <summary>Uses the upstream diagnostic representation for present and absent versions.</summary>
    [TestMethod]
    public void OriginalVersionDescription() =>
        Assert.AreEqual("[aci: 42, e164: _, username_hash: 73]", ChatKeyTransparency.FormatVersions(42, null, 73));

    /// <summary>Prefers the later head and returned identifiers, preserving earlier values for omitted keys.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void OriginalMergeVerifiedState(bool preserveAci)
    {
        var calls = new Queries();
        var earlier = calls.Original with
        {
            Aci = Position(calls.Original.Aci, 1111),
            Phone = Position(calls.Original.Phone!, 1111),
            UsernameHash = null,
            TreeHead = Resize(calls.Original.TreeHead, 1111),
        };
        var later = calls.Original with
        {
            Aci = Position(calls.Original.Aci, 2222),
            Phone = null,
            UsernameHash = Position(calls.Original.UsernameHash!, 2222),
            TreeHead = Resize(calls.Original.TreeHead, 2222),
        };
        var merged = ChatKeyTransparency.MergeAccounts(earlier, later, preserveAci);
        Assert.AreSame(preserveAci ? earlier.Aci : later.Aci, merged.Aci);
        Assert.AreSame(earlier.Phone, merged.Phone);
        Assert.AreSame(later.UsernameHash, merged.UsernameHash);
        Assert.AreSame(later.TreeHead, merged.TreeHead);
        Assert.AreEqual(2222UL, merged.TreeHead.Size);
        var error = Assert.ThrowsExactly<KeyTransparencyException>(() =>
            ChatKeyTransparency.MergeAccounts(later, earlier, preserveAci));
        Assert.AreEqual("The monitored account tree size decreased.", error.Message);
    }

    /// <summary>Refreshes only missing and stale distinguished heads and supplies the old head as the consistency baseline.</summary>
    [TestMethod]
    [DataRow("missing", 0L, true)]
    [DataRow("epoch", 0L, true)]
    [DataRow("age", 60000L, false)]
    [DataRow("age", 0L, false)]
    [DataRow("age", 518400000L, false)]
    [DataRow("age", 1209600000L, false)]
    [DataRow("age", 1209600001L, true)]
    [DataRow("age", -1L, false)]
    public async Task OriginalDistinguishedHeadRefresh(string storedKind, long ageMs, bool refresh)
    {
        var calls = new Queries();
        StoredTreeHead? baseline = storedKind switch
        {
            "missing" => null,
            "epoch" => calls.Distinguished.ToStored(DateTimeOffset.UnixEpoch),
            _ => calls.Distinguished.ToStored(Now.AddMilliseconds(-ageMs)),
        };
        var updatedStored = calls.Distinguished.ToStored(Now);
        updatedStored.Root = ByteString.CopyFrom(Enumerable.Repeat((byte)42, 32).ToArray());
        var updated = VerifiedTreeHead.FromStored(updatedStored);
        calls.Refresh = _ => updated;
        calls.Search = (_, _, _) => new(calls.Original, false, false);

        var (_, returned) = await calls.CheckAsync(baseline: baseline, useProvidedBaseline: true);

        CollectionAssert.AreEqual(refresh ? new[] { "distinguished", "search" } : new[] { "search" }, calls.Order);
        Assert.AreEqual(refresh ? baseline?.Root : null, calls.RefreshBaseline?.Root);
        Assert.AreEqual(refresh ? updatedStored : baseline, returned);
        Assert.AreEqual(returned.Root, calls.PassedTree!.Root);
        Assert.AreEqual(returned.TreeHead.TreeSize, calls.PassedTree.Size);
    }

    /// <summary>Returns the distinguished-head refresh failure before any search.</summary>
    [TestMethod]
    public async Task OriginalDistinguishedFailure()
    {
        var failure = new KeyTransparencyException("Expected test failure.");
        var calls = new Queries { Refresh = _ => throw failure };
        Assert.AreSame(failure, await Assert.ThrowsExactlyAsync<KeyTransparencyException>(() =>
            calls.CheckAsync(useProvidedBaseline: true)));
        CollectionAssert.AreEqual(new[] { "distinguished" }, calls.Order);
    }

    private static bool HasStored(string update) => update is "dropped" or "changed" or "unchanged";

    private static KeyMonitoringState Modify(KeyMonitoringState state, Action<StoredMonitoringData> modify)
    {
        StoredMonitoringData stored = state.ToStored();
        modify(stored);
        return KeyMonitoringState.FromStored(stored);
    }

    private static KeyMonitoringState Bump(KeyMonitoringState state) => Modify(state, stored =>
    {
        ulong position = stored.Ptrs.Keys.Single();
        stored.Ptrs[position]++;
    });

    private static KeyTransparencyAccount Bump(KeyTransparencyAccount state, string field) => field switch
    {
        "ACI" => state with { Aci = Bump(state.Aci) },
        "phone" => state with { Phone = Bump(state.Phone!) },
        "username" => state with { UsernameHash = Bump(state.UsernameHash!) },
        _ => throw new ArgumentOutOfRangeException(nameof(field)),
    };

    private static KeyMonitoringState Position(KeyMonitoringState state, ulong position) => Modify(state, stored =>
    {
        uint version = stored.Ptrs.Values.Single();
        stored.Ptrs.Clear();
        stored.Pos = position;
        stored.Ptrs[position] = version;
    });

    private static VerifiedTreeHead Resize(VerifiedTreeHead head, ulong size)
    {
        var stored = head.ToStored(Now);
        stored.TreeHead.TreeSize = size;
        return VerifiedTreeHead.FromStored(stored);
    }

    private sealed class Queries : IKeyTransparencyQueries
    {
        internal Queries()
        {
            var (_, account, distinguished) = KeyTransparencyTests.Fixture();
            Original = KeyTransparencyAccount.FromStored(account);
            Distinguished = distinguished;
        }

        internal KeyTransparencyAccount Original { get; }
        internal VerifiedTreeHead Distinguished { get; }
        internal List<string> Order { get; } = [];
        internal KeyTransparencyAccount? MonitorState { get; private set; }
        internal KeyTransparencyAccount? SearchState { get; private set; }
        internal E164? MonitoredPhone { get; private set; }
        internal ReadOnlyMemory<byte>? MonitoredUsername { get; private set; }
        internal KeyTransparencyPhone? SearchedPhone { get; private set; }
        internal ReadOnlyMemory<byte>? SearchedUsername { get; private set; }
        internal VerifiedTreeHead? RefreshBaseline { get; private set; }
        internal VerifiedTreeHead? PassedTree { get; private set; }
        internal Func<KeyTransparencyAccount, E164?, ReadOnlyMemory<byte>?, KeyTransparencyAccount>? Monitor { get; set; }
        internal Func<KeyTransparencyAccount?, KeyTransparencyPhone?, ReadOnlyMemory<byte>?, KeyTransparencySearchResult>? Search { get; set; }
        internal Func<VerifiedTreeHead?, VerifiedTreeHead>? Refresh { get; set; }

        internal Task<(KeyTransparencySearchResult, StoredTreeHead)> CheckAsync(KeyTransparencyAccount? previous = null,
            KeyTransparencyPhone? phone = null, ReadOnlyMemory<byte>? username = null, bool selfCheck = false,
            bool discoverable = true, StoredTreeHead? baseline = null, bool useProvidedBaseline = false) =>
            ChatKeyTransparency.CheckAsync(this, new FakeTimeProvider(Now), AccountId, Identity, phone, username, previous,
                useProvidedBaseline ? baseline : Distinguished.ToStored(Now), selfCheck, discoverable, CancellationToken.None);

        Task<VerifiedTreeHead> IKeyTransparencyQueries.GetDistinguishedAsync(VerifiedTreeHead? last, CancellationToken cancellationToken)
        {
            Order.Add("distinguished");
            RefreshBaseline = last;
            Assert.IsNotNull(Refresh);
            return Task.FromResult(Refresh(last));
        }

        Task<KeyTransparencySearchResult> IKeyTransparencyQueries.SearchAsync(Aci aci, PublicKey key, VerifiedTreeHead distinguished,
            KeyTransparencyPhone? phone, ReadOnlyMemory<byte>? usernameHash, KeyTransparencyAccount? previous, CancellationToken cancellationToken)
        {
            Order.Add("search");
            Assert.AreEqual(AccountId, aci);
            Assert.AreSame(Identity, key);
            SearchState = previous;
            SearchedPhone = phone;
            SearchedUsername = usernameHash;
            PassedTree = distinguished;
            Assert.IsNotNull(Search);
            return Task.FromResult(Search(previous, phone, usernameHash));
        }

        Task<KeyTransparencyAccount> IKeyTransparencyQueries.MonitorAsync(Aci aci, KeyTransparencyAccount account,
            VerifiedTreeHead distinguished, E164? phone, ReadOnlyMemory<byte>? usernameHash, CancellationToken cancellationToken)
        {
            Order.Add("monitor");
            Assert.AreEqual(AccountId, aci);
            Assert.AreEqual(Distinguished.Root, distinguished.Root);
            MonitorState = account;
            MonitoredPhone = phone;
            MonitoredUsername = usernameHash;
            Assert.IsNotNull(Monitor);
            return Task.FromResult(Monitor(account, phone, usernameHash));
        }
    }
}
