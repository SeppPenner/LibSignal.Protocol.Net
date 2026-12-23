// Copyright 2026 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/handshake.rs (libsignal v0.110.0).

#nullable enable

using System.Security.Cryptography;

namespace LibSignal.Protocol;

internal interface IHandshake<TInitiator, TRecipient, TMessage, TSecret>
{
    /// <summary>Derives the initiator's shared secret and returns the message needed by the recipient.</summary>
    static abstract (TMessage Message, TSecret Secret) Initiate(TInitiator parameters, RandomNumberGenerator? random);

    /// <summary>Derives the recipient's shared secret from the received handshake material.</summary>
    static abstract TSecret Accept(TRecipient parameters);
}
