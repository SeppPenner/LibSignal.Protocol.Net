// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of src/encoding.rs (spqr v1.7.1).

#nullable enable

namespace LibSignal.Spqr.Encoding;

internal readonly record struct Chunk(ushort Index, byte[] Data)
{
    internal const int Size = 32;
}
