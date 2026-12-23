// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/svrb/src/lib.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Crypto.Ristretto;
using LibSignal.Svrb.Proto;

namespace LibSignal.Svrb;

/// <summary>The creation requests for a version 4 secure backup and the resulting encryption key.</summary>
public sealed class Backup4
{
    private Backup4(ReadOnlyMemory<byte>[] requests, ReadOnlyMemory<byte> output)
    {
        Requests = Array.AsReadOnly(requests);
        Output = output;
    }

    /// <summary>Gets the serialized request for each server in the input order.</summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> Requests { get; }

    /// <summary>Gets the 32-byte encryption key recovered from the backup.</summary>
    public ReadOnlyMemory<byte> Output { get; }

    /// <summary>Creates server requests and derives the version 4 backup encryption key.</summary>
    public static Backup4 Create(IReadOnlyList<ulong> serverIds, ReadOnlySpan<byte> password, uint maxTries)
    {
        ArgumentOutOfRangeException.ThrowIfZero(serverIds.Count);
        ArgumentOutOfRangeException.ThrowIfZero(maxTries);
        byte[] input = SvrbProtocol.PasswordInput(password);
        byte[] encryption = RandomNumberGenerator.GetBytes(32);
        Scalar oprf = SvrbProtocol.RandomScalar();
        byte[] auth = SvrbProtocol.AuthSecret(input, RistrettoPoint.FromUniformBytes(input) * oprf);
        try
        {
            int count = serverIds.Count;
            Scalar[] oprfShares = SvrbProtocol.ShareScalar(count, oprf);
            byte[][] encryptionShares = SvrbProtocol.ShareBytes(count, encryption);
            Scalar[] zeroShares = SvrbProtocol.ShareScalar(count, Scalar.Zero);
            uint version = BinaryPrimitives.ReadUInt32LittleEndian(RandomNumberGenerator.GetBytes(4));
            var requests = new ReadOnlyMemory<byte>[count];
            for (int i = 0; i < count; i++)
            {
                Scalar authorization = SvrbProtocol.AuthorizationScalar(auth, serverIds[i]);
                requests[i] = new Request4
                {
                    Create = new Request4.Types.Create
                    {
                        Version = version,
                        MaxTries = maxTries,
                        OprfSecretshare = ByteString.CopyFrom(oprfShares[i].ToBytes()),
                        AuthCommitment = ByteString.CopyFrom((RistrettoPoint.BasePoint * authorization).Encode()),
                        EncryptionSecretshare = ByteString.CopyFrom(encryptionShares[i]),
                        ZeroSecretshare = ByteString.CopyFrom(zeroShares[i].ToBytes()),
                    },
                }.ToByteArray();
            }
            return new Backup4(requests, SvrbProtocol.EncryptionKey(encryption, auth));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(encryption);
            CryptographicOperations.ZeroMemory(auth);
        }
    }

    /// <summary>Decodes a persisted version 4 backup plan.</summary>
    public static Backup4 FromProtobuf(Proto.Backup4 backup)
    {
        if (backup.Output.Length != 32)
            throw new SvrbException(SvrbError.BadData);
        return new Backup4(backup.Requests.Select(b => b.Memory).ToArray(), backup.Output.Memory);
    }

    /// <summary>Converts the backup plan to its persisted protobuf form.</summary>
    public Proto.Backup4 ToProtobuf()
    {
        var backup = new Proto.Backup4 { Output = ByteString.CopyFrom(Output.Span) };
        backup.Requests.AddRange(Requests.Select(b => ByteString.CopyFrom(b.Span)));
        return backup;
    }
}
