// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/infra/src/utils/binary_heap.rs tests (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Net;
using Microsoft.Extensions.Time.Testing;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Net;

/// <summary>Exercises the original minimum queue input orders through the managed route scheduler.</summary>
[TestClass]
public sealed class RoutePriorityReferenceTests
{
    /// <summary>Drains all original scalar and keyed priority orders, preserving duplicate priorities and payloads.</summary>
    [TestMethod]
    [DataRow("ordered scalar", "1: ,2: ,10: ,20: ")]
    [DataRow("peek scalar", "2: ,2: ,3: ,4: ,5: ")]
    [DataRow("ordered keyed", "1:c,2:d,10:a,20:b")]
    [DataRow("peek keyed", "2:e,3:d,4:c,5:a,5:b")]
    public async Task OriginalMinimumRouteQueue(string scenario, string expected)
    {
        (int Priority, char Value)[] input = scenario switch
        {
            "ordered scalar" => [(10, ' '), (20, ' '), (1, ' '), (2, ' ')],
            "peek scalar" => [(5, ' '), (4, ' '), (3, ' '), (2, ' '), (2, ' ')],
            "ordered keyed" => [(10, 'a'), (20, 'b'), (1, 'c'), (2, 'd')],
            _ => [(5, 'a'), (5, 'b'), (4, 'c'), (3, 'd'), (2, 'e')],
        };
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var clock = new FakeTimeProvider();
        var history = new RouteHistory(clock);
        int[] ranks = input.Select(item => item.Priority).Distinct().Order().ToArray();
        var started = new List<string>();
        var routes = new List<Func<CancellationToken, Task<RouteConnector.Candidate<MemoryStream>[]>>>();
        for (int i = 0; i < input.Length; i++)
        {
            var (priority, value) = input[i];
            var key = new RouteHistory.RouteKey("localhost", i + 1, "127.0.0.1");
            history.Record(Enumerable.Repeat(new RouteHistory.Outcome(key, TimeSpan.Zero, false),
                Array.IndexOf(ranks, priority) + 1).ToArray());
            routes.Add(_ => Task.FromResult(new RouteConnector.Candidate<MemoryStream>[]
            {
                new(key, _ =>
                {
                    started.Add($"{priority}:{value}");
                    return Task.FromException<MemoryStream>(new IOException("Route unavailable."));
                }),
            }));
        }
        Task<MemoryStream> all = RouteConnector.RaceAsync(routes, clock, history, limit.Token);
        Assert.IsEmpty(started);
        clock.Advance(TimeSpan.FromSeconds(30));
        var error = await Assert.ThrowsExactlyAsync<IOException>(() => all);
        Assert.AreEqual("Route unavailable.", error.Message);
        CollectionAssert.AreEqual(expected.Split(','), started);
    }
}
