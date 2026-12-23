// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/protocol/src/sealed_sender.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using LibSignal.Core;

namespace LibSignal.Protocol;

internal static class KnownServerCertificates
{
    // The associated roots verify these fixtures. Callers still supply every root they trust.
    internal static IReadOnlyDictionary<uint, (PublicKey Root, ServerCertificate Certificate)> Entries { get; } =
        new Dictionary<uint, (PublicKey, ServerCertificate)>
        {
            [2] = Parse("BYhU6tPjqP46KGZEzRs1OL4U39V5dlPJ/X09ha4rErkm",
                "0a25080212210539450d63ebd0752c0fd4038b9d07a916f5e174b756d409b5ca79f4c97400631e124064c5a38b1e927497d3d4786b101a623ab34a7da3954fae126b04dba9d7a3604ed88cdc8550950f0d4a9134ceb7e19b94139151d2c3d6e1c81e9d1128aafca806"),
            [3] = Parse("BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6",
                "0a250803122105bc9d1d290be964810dfa7e94856480a3f7060d004c9762c24c575a1522353a5a1240c11ec3c401eb0107ab38f8600e8720a63169e0e2eb8a3fae24f63099f85ea319c3c1c46d3454706ae2a679d1fee690a488adda98a2290b66c906bb60295ed781"),
            [0x7357C357] = Parse("BS/lfaNHzWJDFSjarF+7KQcw//aEr8TPwu2QmV9Yyzt0",
                "0a2908d786df9a07122105847c0d2c375234f365e660955187a3735a0f7613d1609d3a6a4d8c53aeaa5a221240e0b9ebacdfc3aa2827f7924b697784d1c25e44ca05dd433e1a38dc6382eb2730d419ca9a250b1be9d5a9463e61efd6781777a91b83c97b844d014206e2829785"),
        };

    internal static ServerCertificate Resolve(uint keyId) => Entries.TryGetValue(keyId, out var entry)
        ? entry.Certificate
        : throw new SignalProtocolException(SignalProtocolError.UnknownSealedSenderServerCertificateId,
            $"Unknown server certificate ID: {keyId}.");

    private static (PublicKey, ServerCertificate) Parse(string trustRoot, string certificate) =>
        (PublicKey.Deserialize(Convert.FromBase64String(trustRoot)),
            ServerCertificate.Deserialize(Convert.FromHexString(certificate)));
}
