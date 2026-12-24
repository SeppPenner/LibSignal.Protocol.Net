// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/internal/push/ContentRange.java
// (Signal-Android v8.40.2).

#nullable enable

using System.Globalization;
using System.Text.RegularExpressions;

namespace LibSignal.Service;

/// <summary>A range of group revisions reported in a Content-Range header.</summary>
/// <param name="RangeStart">The first revision in the page.</param>
/// <param name="RangeEnd">The last revision in the page.</param>
/// <param name="TotalSize">The total size reported by the server.</param>
public sealed partial record ContentRange(int RangeStart, int RangeEnd, int TotalSize)
{
    /// <summary>Parses an Android-compatible versions range, or returns null for a malformed header.</summary>
    public static ContentRange? Parse(string? header)
    {
        if (header is null)
            return null;
        Match match = Versions().Match(header);
        return match.Success &&
            int.TryParse(match.Groups[1].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out int start) &&
            int.TryParse(match.Groups[2].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out int end) &&
            int.TryParse(match.Groups[3].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out int total)
            ? new(start, end, total) : null;
    }

    [GeneratedRegex(@"\Aversions ([0-9]+)-([0-9]+)/([0-9]+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex Versions();
}
