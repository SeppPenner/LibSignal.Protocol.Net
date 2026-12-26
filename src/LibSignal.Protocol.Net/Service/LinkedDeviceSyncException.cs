// SPDX-License-Identifier: AGPL-3.0-only
// Companion to the port of lib/libsignal-service/src/main/java/org/whispersystems/signalservice/api/
// SignalServiceMessageSender.java (Signal-Android v8.40.2).

#nullable enable

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using LibSignal.Service.Messages;

namespace LibSignal.Service;

/// <summary>A linked-device sync failed after the corresponding recipient sends completed.</summary>
public sealed class LinkedDeviceSyncException : IOException
{
    private readonly Func<CancellationToken, Task<SendMessageResult>> retry;

    internal LinkedDeviceSyncException(IReadOnlyList<SendMessageResult> recipientResults, SendMessageResult.Failure syncFailure,
        Func<CancellationToken, Task<SendMessageResult>> retry)
        : base("The linked-device sync failed after the recipient sends completed.", syncFailure.Error)
    {
        RecipientResults = Array.AsReadOnly(recipientResults.ToArray());
        SyncFailure = syncFailure;
        this.retry = retry;
    }

    /// <summary>The original outcomes of sending to the recipients.</summary>
    public IReadOnlyList<SendMessageResult> RecipientResults { get; }

    /// <summary>The outcome of sending the copy to linked devices.</summary>
    public SendMessageResult.Failure SyncFailure { get; }

    /// <summary>Retries the original sync on the sending account.</summary>
    public Task<SendMessageResult> RetrySyncAsync(CancellationToken cancellationToken = default) => retry(cancellationToken);
}
