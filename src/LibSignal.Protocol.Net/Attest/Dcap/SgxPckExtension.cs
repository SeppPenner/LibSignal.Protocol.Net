// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/attest/src/dcap/sgx_x509.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Globalization;

namespace LibSignal.Attest.Dcap;

internal sealed record SgxPckExtension(byte[] Fmspc, byte[] PceId, byte[] Components, ushort PceSvn)
{
    internal const string Oid = "1.2.840.113741.1.13.1";

    internal static SgxPckExtension Parse(ReadOnlyMemory<byte> der)
    {
        var reader = new AsnReader(der, AsnEncodingRules.DER);
        Dictionary<string, AsnReader> entries = ReadExtensions(reader, 7);
        reader.ThrowIfNotEmpty();
        RequireOctets(entries[Oid + ".1"], 16);
        Dictionary<string, AsnReader> tcb = ReadExtensions(entries[Oid + ".2"], 18);
        entries[Oid + ".2"].ThrowIfNotEmpty();
        byte[] components = new byte[16];
        for (int i = 0; i < components.Length; i++)
            components[i] = (byte)RequireInteger(tcb[Oid + ".2." + (i + 1).ToString(CultureInfo.InvariantCulture)], byte.MaxValue);
        ushort pceSvn = RequireInteger(tcb[Oid + ".2.17"], ushort.MaxValue);
        RequireOctets(tcb[Oid + ".2.18"], 16);
        byte[] pceId = RequireOctets(entries[Oid + ".3"], 2);
        byte[] fmspc = RequireOctets(entries[Oid + ".4"], 6);
        SgxType type = entries[Oid + ".5"].ReadEnumeratedValue<SgxType>();
        entries[Oid + ".5"].ThrowIfNotEmpty();
        if (!Enum.IsDefined(type))
            throw new AttestationException("Unknown SGX PCK type.");
        RequireOctets(entries[Oid + ".6"], 16);
        Dictionary<string, AsnReader> config = ReadExtensions(entries[Oid + ".7"], 3);
        entries[Oid + ".7"].ThrowIfNotEmpty();
        for (int i = 1; i <= 3; i++)
        {
            AsnReader attribute = config[Oid + ".7." + i.ToString(CultureInfo.InvariantCulture)];
            attribute.ReadBoolean();
            attribute.ThrowIfNotEmpty();
        }
        return new SgxPckExtension(fmspc, pceId, components, pceSvn);
    }

    private enum SgxType
    {
        Standard,
        Scalable,
    }

    private static Dictionary<string, AsnReader> ReadExtensions(AsnReader reader, int count)
    {
        var entries = new Dictionary<string, AsnReader>(StringComparer.Ordinal);
        AsnReader sequence = reader.ReadSequence();
        while (sequence.HasData)
        {
            AsnReader entry = sequence.ReadSequence();
            if (!entries.TryAdd(entry.ReadObjectIdentifier(), entry) || entries.Count > count)
                throw new AttestationException("Unexpected or duplicate entry in the SGX PCK extension.");
        }
        if (entries.Count != count)
            throw new AttestationException("Missing entry in the SGX PCK extension.");
        return entries;
    }

    private static byte[] RequireOctets(AsnReader reader, int length)
    {
        byte[] octets = reader.ReadOctetString();
        reader.ThrowIfNotEmpty();
        if (octets.Length != length)
            throw new AttestationException("Invalid SGX PCK extension field length.");
        return octets;
    }

    private static ushort RequireInteger(AsnReader reader, ushort maximum)
    {
        if (!reader.TryReadUInt32(out uint value) || value > maximum)
            throw new AttestationException("Invalid SGX PCK security version.");
        reader.ThrowIfNotEmpty();
        return (ushort)value;
    }
}
