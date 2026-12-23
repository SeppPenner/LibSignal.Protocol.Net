// Copyright 2020-2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/tahini.rs (libsignal v0.110.0).

#nullable enable

using System;
using LibSignal.Protocol.Proto.Storage;
using LastAct = LibSignal.Protocol.Proto.Storage.TahiniSessionManagementState.Types.LastAct;
using Origin = LibSignal.Protocol.Proto.Storage.SessionStructure.Types.Origin;

namespace LibSignal.Protocol;

internal static class Tahini
{
    internal const uint MaxDirectionChanges = 5;

    internal static void OnSend(SessionRecord record)
    {
        var state = record.EnsureTahini();
        if (state.LastAct == LastAct.ReceiveInactive)
            state.DirectionChangeCtr++;
        state.LastAct = LastAct.Send;
    }

    internal static void OnReceive(SessionRecord record, bool active)
    {
        var state = record.EnsureTahini();
        if (active)
        {
            state.LastAct = LastAct.ReceiveActive;
            return;
        }

        if (state.LastAct is not (LastAct.ReceiveActive or LastAct.ReceiveInactive or LastAct.Unset))
            state.DirectionChangeCtr++;
        state.LastAct = LastAct.ReceiveInactive;
        if (state.DirectionChangeCtr > MaxDirectionChanges)
        {
            record.ArchiveCurrentState();
            state.DirectionChangeCtr = 0;
        }
    }

    internal static void OnReceiveSessionState(SessionStructure session)
    {
        if (session.PendingPreKey is null)
            return;
        SessionState.ClearPending(session);
        if (session.Origin == Origin.LocalNew)
            session.Origin = Origin.LocalAcked;
    }

    internal static bool MayMatchRetransmittedInitiation(SessionStructure session) => session.Origin switch
    {
        Origin.LocalNew or Origin.LocalAcked => false,
        Origin.Remote => true,
        _ => session.PendingPreKey is null,
    };

    internal static void OnInitiate(SessionRecord record, SessionStructure session)
    {
        session.Origin = Origin.LocalNew;
        record.ReplaceActive(session);
        var state = record.EnsureTahini();
        state.DirectionChangeCtr = 0;
        state.LastAct = LastAct.Unset;
    }

    internal static bool IncomingBecomesActive(SessionRecord record, ReadOnlySpan<byte> id, IdentityKey incomingIdentity) =>
        record.Active is not { PendingPreKey: not null } active ||
        SessionState.RemoteIdentity(active) != incomingIdentity ||
        id.SequenceCompareTo(active.AliceBaseKey.Span) > 0;

    internal static void CommitReceivedInitiation(SessionRecord record, SessionStructure session, bool active)
    {
        session.Origin = Origin.Remote;
        if (active)
        {
            record.ReplaceActive(session);
            record.EnsureTahini().DirectionChangeCtr = 0;
        }
        else
        {
            record.Archive(session);
        }
        OnReceive(record, active);
    }
}
