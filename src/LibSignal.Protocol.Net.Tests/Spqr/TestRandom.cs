// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of the randomized test harnesses in src/test and src/chain.rs (spqr v1.7.1).

#nullable enable

using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace LibSignal.Spqr.Tests;

internal sealed class TestRandom(int seed) : Random(seed), ISpqrRandom
{
    /// <inheritdoc/>
    public void Fill(Span<byte> destination) => NextBytes(destination);

    internal static IEnumerable<int> Seeds(int randomCount = 8)
    {
        foreach (int value in new[] { 0, 1, 41, 1275, 0x5EED, int.MaxValue })
            yield return value;
        for (int i = 0; i < randomCount; i++)
            yield return RandomNumberGenerator.GetInt32(int.MaxValue);
    }
}
