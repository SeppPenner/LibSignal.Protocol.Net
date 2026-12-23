// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/backup/time.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace LibSignal.MessageBackup.Backup;

internal sealed class TimestampWarnings(Action<string>? warn = null)
{
    private const ulong ExpectedStart = 946_684_800_000;
    private const ulong ExpectedEnd = 4_102_444_800_000;
    private const int WarnBeforeSuppression = 4;

    // Backup state processes each frame synchronously. A scope preserves the owning backup's warning counts.
    [ThreadStatic]
    private static TimestampWarnings? active;

    private readonly Dictionary<(string Field, string File, int Line, string Issue), int> counts = [];

    internal Scope Activate()
    {
        var scope = new Scope(active);
        active = this;
        return scope;
    }

    internal static void Report(ulong timestamp, string field, string file, int line)
    {
        if (active is not { } warnings || timestamp is >= ExpectedStart and <= ExpectedEnd)
            return;

        string issue = timestamp == 0 ? "unexpectedly zero" : timestamp < ExpectedStart ? "far in the past" : "far in the future";
        var key = (field, file, line, issue);
        int count = warnings.counts.GetValueOrDefault(key);
        if (count > WarnBeforeSuppression)
            return;
        warnings.counts[key] = count + 1;
        string suffix = count == WarnBeforeSuppression ? " (further warnings will be suppressed)" : "";
        warnings.Write($"timestamp {field} value {timestamp} is {issue}{suffix}");
    }

    private void Write(string warning)
    {
        if (warn is null)
            Trace.TraceWarning(warning);
        else
            warn(warning);
    }

    internal readonly ref struct Scope(TimestampWarnings? previous)
    {
        /// <summary>Restores the warning scope for the surrounding operation.</summary>
        public void Dispose() => active = previous;
    }
}
