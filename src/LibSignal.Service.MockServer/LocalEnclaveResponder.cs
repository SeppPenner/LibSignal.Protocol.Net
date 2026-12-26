// SPDX-License-Identifier: AGPL-3.0-only

using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Attest;
using LibSignal.Attest.Noise;
using LibSignal.Core;
using LibSignal.Net.Proto.Svr2;

namespace LibSignal.Service.MockServer;

internal sealed class LocalEnclaveResponder
{
    private readonly PrivateKey key = PrivateKey.Generate();

    internal byte[] PublicKey => key.GetPublicKey().GetPublicKeyBytes();

    internal (ClientConnection Connection, byte[] Reply) Accept(ReadOnlySpan<byte> initialRequest)
    {
        using var handshake = new NoiseHandshake(NoisePattern.NkHfs, false, key.Serialize());
        if (handshake.Read(initialRequest).Length != 0)
            throw new AttestationException("Unexpected payload in the local enclave handshake.");
        byte[] response = handshake.Write([]);
        return (handshake.Complete(), response);
    }
}

internal sealed class LocalSvr2Backup
{
    private ByteString pin = ByteString.Empty;
    private ByteString data = ByteString.Empty;
    private uint tries;

    internal bool IsExposed { get; private set; }

    internal Response Reply(Request request)
    {
        switch (request.InnerCase)
        {
            case Request.InnerOneofCase.Backup:
                var backup = request.Backup;
                pin = backup.Pin;
                data = backup.Data;
                tries = backup.MaxTries;
                IsExposed = false;
                return new() { Backup = new() { Status = BackupResponse.Types.Status.Ok } };
            case Request.InnerOneofCase.Expose:
                bool matches = !data.IsEmpty && data == request.Expose.Data;
                if (matches)
                    IsExposed = true;
                return new() { Expose = new() { Status = matches ? ExposeResponse.Types.Status.Ok : ExposeResponse.Types.Status.Error } };
            case Request.InnerOneofCase.Restore:
                if (!IsExposed || tries == 0)
                    return new() { Restore = new() { Status = RestoreResponse.Types.Status.Missing } };
                if (!CryptographicOperations.FixedTimeEquals(pin.Span, request.Restore.Pin.Span))
                {
                    tries--;
                    return new() { Restore = new() { Status = RestoreResponse.Types.Status.PinMismatch, Tries = tries } };
                }
                return new() { Restore = new() { Status = RestoreResponse.Types.Status.Ok, Tries = tries, Data = data } };
            case Request.InnerOneofCase.Delete:
                pin = ByteString.Empty;
                data = ByteString.Empty;
                tries = 0;
                IsExposed = false;
                return new() { Delete = new() };
            default:
                return new();
        }
    }
}
