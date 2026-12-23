// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/zkgroup/src/crypto/uid_struct.rs and rust/zkgroup/src/crypto/uid_encryption.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.IO;
using System.Security.Cryptography;
using LibSignal.Core;
using LibSignal.Crypto.Ristretto;
using LibSignal.Serialization;
using LibSignal.ZkCredential;

namespace LibSignal.ZkGroup;

internal sealed record Uid(byte[] RawUuid, AttributePoints Points)
{
    internal static readonly AttributeDomain Domain = ProfileKeyPoints.DeriveDomain("Signal_ZKGroup_20230419_UidEncryption",
        "Signal_ZKGroup_20200424_Constant_UidEncryption_SystemParams_Generate"u8);

    internal static Uid FromServiceId(ServiceId id)
    {
        byte[] uuid = id.Uuid.ToByteArray(bigEndian: true);
        return new(uuid, new(FirstPoint(id), RistrettoPoint.LizardEncode(uuid)));
    }

    internal static Uid FalsePni(Aci aci, ReadOnlySpan<byte> salt)
    {
        Span<byte> combined = stackalloc byte[64];
        Convert.FromHexString("019faa2b7bcb70c2ac7fcd770414689a").CopyTo(combined);
        SHA256.HashData(salt, combined.Slice(16, 32));
        aci.Uuid.TryWriteBytes(combined[48..], bigEndian: true, out _);
        Span<byte> hash = stackalloc byte[20];
        SHA1.HashData(combined, hash);
        hash[6] = (byte)((hash[6] & 0x0f) | 0x50);
        hash[8] = (byte)((hash[8] & 0x3f) | 0x80);
        var pni = FromServiceId(new Pni(new Guid(hash[..16], bigEndian: true)).ToServiceId());
        return pni with { RawUuid = new byte[16] };
    }

    internal static RistrettoPoint FirstPoint(ServiceId id)
    {
        using var sho = ZkGroupSho.Create("Signal_ZKGroup_20200424_UID_CalcM1"u8, id.ToBinary());
        return sho.GetPoint();
    }

    internal static ServiceId Decrypt(AttributeKeyPair key, AttributePoints ciphertext)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (!key.DecryptSecondPoint(ciphertext).TryLizardDecode(bytes) || key.First == Scalar.Zero)
            throw new CryptographicException("Invalid service ID ciphertext.");

        Guid uuid = new(bytes, bigEndian: true);
        var aci = new ServiceId(ServiceIdKind.Aci, uuid);
        var pni = new ServiceId(ServiceIdKind.Pni, uuid);
        var expected = key.First.Invert() * ciphertext.First;
        ulong aciMatch = expected.EqualMask(FirstPoint(aci));
        ulong pniMatch = expected.EqualMask(FirstPoint(pni));
        if ((aciMatch | pniMatch) == 0)
            throw new CryptographicException("Invalid service ID ciphertext.");
        return new((ServiceIdKind)(pniMatch & 1), uuid);
    }

    internal void Write(BinaryWriter writer)
    {
        writer.Write(RawUuid);
        Points.Write(writer);
    }

    internal static Uid Read(ref BincodeReader reader) => new(reader.Take(16).ToArray(), AttributePoints.Read(ref reader));
}
