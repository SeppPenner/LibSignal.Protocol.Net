// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/NetworkResultTest.kt
// (Signal-Android v8.40.2).

#nullable enable

using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using LibSignal.Net;
using LibSignal.Service;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Checks fetch result classification and observer behavior across result chains.</summary>
[TestClass]
public sealed class NetworkResultTests
{
    /// <summary>Preserves the original success value or exception and the status response details.</summary>
    [TestMethod]
    public async Task FetchClassification()
    {
        var result = await Fetch(null);
        Assert.AreEqual(1, ((NetworkResult<int>.Success)result).Value);

        var expectedStatus = Status404();
        var status = (NetworkResult<int>.StatusCodeError)await Fetch(expectedStatus);
        Assert.AreSame(expectedStatus, status.Error);
        Assert.AreEqual(404, status.Error.StatusCode);
        Assert.AreEqual("body", Encoding.UTF8.GetString(status.Error.Body!.Value.Span));

        var expectedNetwork = new IOException("general exception");
        var network = (NetworkResult<int>.NetworkError)await Fetch(expectedNetwork);
        Assert.AreSame(expectedNetwork, network.Error);

        var expectedApplication = new InvalidOperationException("test");
        var application = (NetworkResult<int>.ApplicationError)await Fetch(expectedApplication);
        Assert.AreSame(expectedApplication, application.Error);
        Assert.AreSame(expectedApplication, await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            NetworkResult<int>.CaptureAsync(_ => Task.FromException<int>(expectedApplication))));
    }

    /// <summary>Transforms successful fetches and skips both composition callbacks after an application error.</summary>
    [TestMethod]
    public async Task MapAndThenRespectSuccess()
    {
        var success = await Fetch(null);
        Assert.AreEqual(2, success.Map(_ => 2).GetValueOrThrow());
        Assert.AreEqual(2, (await success.ThenAsync((_, _) => Task.FromResult<NetworkResult<int>>(new NetworkResult<int>.Success(2))))
            .GetValueOrThrow());

        var error = new InvalidOperationException("test");
        var failed = await Fetch(error);
        var mapped = failed.Map<int>(_ => throw new AssertFailedException("The mapper ran after an application error."));
        var chained = await failed.ThenAsync<int>((_, _) => throw new AssertFailedException("The next operation ran after an application error."));
        Assert.AreSame(error, ((NetworkResult<int>.ApplicationError)mapped).Error);
        Assert.AreSame(error, ((NetworkResult<int>.ApplicationError)chained).Error);
    }

    /// <summary>Runs success callbacks once and preserves their effect when a subsequent operation fails.</summary>
    [TestMethod]
    public async Task SuccessObservation()
    {
        var error = new InvalidOperationException("test");
        var failed = await Fetch(error);
        var success = await Fetch(null);
        int calls = 0;
        Assert.AreSame(failed, failed.RunIfSuccessful(_ => calls++));
        Assert.AreEqual(0, calls);
        Assert.AreSame(success, success.RunIfSuccessful(value => calls += value));
        Assert.AreEqual(1, calls);
        var result = await success.RunIfSuccessful(value => calls += value).ThenAsync((_, _) => Fetch(error));
        Assert.AreSame(error, ((NetworkResult<int>.ApplicationError)result).Error);
        Assert.AreEqual(2, calls);
    }

    /// <summary>Invokes a matching observer exactly once when registered before or after a failing fetch.</summary>
    [TestMethod]
    [DataRow(true, 0)]
    [DataRow(true, 1)]
    [DataRow(true, 2)]
    [DataRow(true, 3)]
    [DataRow(false, 0)]
    [DataRow(false, 1)]
    [DataRow(false, 2)]
    [DataRow(false, 3)]
    public async Task ErrorObservation(bool status, int placement)
    {
        Exception error = status ? Status404() : new InvalidOperationException("test");
        int calls = 0;
        void Observe(Exception actual)
        {
            Assert.AreSame(error, actual);
            calls++;
        }

        var result = await Fetch(placement < 2 ? error : null);
        result = status ? result.RunOnStatusCodeError(Observe) : result.RunOnApplicationError(Observe);
        Assert.AreEqual(placement < 2 ? 1 : 0, calls);
        if (placement == 1)
        {
            result = result.Map(_ => 1);
            result = await result.ThenAsync((_, _) => Fetch(null));
            result = result.Map(_ => 3);
        }
        if (placement == 3)
        {
            result = await result.ThenAsync((_, _) => Fetch(null));
            Assert.AreEqual(0, calls);
        }
        if (placement >= 2)
            result = await result.ThenAsync((_, _) => Fetch(error));
        if (status)
            Assert.AreSame(error, ((NetworkResult<int>.StatusCodeError)result).Error);
        else
            Assert.AreSame(error, ((NetworkResult<int>.ApplicationError)result).Error);
        Assert.AreEqual(1, calls);
    }

    /// <summary>Leaves unrelated results untouched when registering a status or application error observer.</summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task OtherOutcomesDoNotInvokeObserver(bool status)
    {
        Exception?[] outcomes = [null, new IOException("network error"), status ? new InvalidOperationException("application error") : Status404()];
        int calls = 0;
        foreach (var error in outcomes)
        {
            var result = await Fetch(error);
            _ = status ? result.RunOnStatusCodeError(_ => calls++) : result.RunOnApplicationError(_ => calls++);
        }
        Assert.AreEqual(0, calls);
    }

    /// <summary>Keeps observers on the selected chain while preserving record value equality.</summary>
    [TestMethod]
    public async Task ObservingDoesNotChangeOtherChains()
    {
        var baseline = await Fetch(null);
        int calls = 0;
        var observed = baseline.RunOnApplicationError(_ => calls++);
        Assert.AreEqual(baseline, observed);
        var error = new InvalidOperationException("test");
        var other = await baseline.ThenAsync((_, _) => Fetch(error));
        Assert.AreEqual(0, calls);
        var selected = await observed.Map(value => value.ToString()).ThenAsync((_, _) => Fetch(error));
        Assert.AreEqual(other, selected);
        Assert.AreEqual(1, calls);
    }

    /// <summary>Converts a failing transformation to an application result and calls a repeated observer once.</summary>
    [TestMethod]
    public async Task ObservesMapExceptionOnce()
    {
        var error = new InvalidOperationException("test");
        int calls = 0;
        void Observe(Exception actual)
        {
            Assert.AreSame(error, actual);
            calls++;
        }

        var observed = (await Fetch(null)).RunOnApplicationError(Observe).RunOnApplicationError(Observe);
        var result = observed.Map<string>(_ => throw error);
        Assert.AreSame(error, ((NetworkResult<string>.ApplicationError)result).Error);
        Assert.AreEqual(1, calls);
    }

    private static Task<NetworkResult<int>> Fetch(Exception? error) => NetworkResult<int>.FromFetchAsync(_ =>
        error is null ? Task.FromResult(1) : Task.FromException<int>(error));

    private static ServiceStatusException Status404() => new(new ChatResponse(404, "not found", [], "body"u8.ToArray()));
}
