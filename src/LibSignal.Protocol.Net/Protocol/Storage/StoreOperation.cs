// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of the exclusive store borrows in rust/protocol/src/session_management.rs and group_cipher.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

namespace LibSignal.Protocol;

internal readonly struct StoreOperation : IDisposable
{
    private static readonly ConditionalWeakTable<object, SemaphoreSlim> Gates = new();
    private readonly SemaphoreSlim gate;

    private StoreOperation(SemaphoreSlim gate) => this.gate = gate;

    internal static async ValueTask<StoreOperation> EnterAsync(object store)
    {
        var gate = Gates.GetValue(store, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync().ConfigureAwait(false);
        return new StoreOperation(gate);
    }

    /// <inheritdoc/>
    public void Dispose() => gate.Release();
}
