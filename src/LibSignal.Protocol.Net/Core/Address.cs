// Copyright 2020-2022 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/core/src/address.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Globalization;
using System.Text;

namespace LibSignal.Core;

/// <summary>A device number in the range 1 through 127.</summary>
public readonly record struct DeviceId : IComparable<DeviceId>
{
    /// <summary>Creates a device number.</summary>
    public DeviceId(int value)
    {
        if (value is < 1 or > 127)
            throw new ArgumentOutOfRangeException(nameof(value), "Device ID is out of range.");
        Value = (byte)value;
    }

    /// <summary>Gets the numeric device ID.</summary>
    public byte Value { get; }

    /// <inheritdoc/>
    public int CompareTo(DeviceId other) => Value.CompareTo(other.Value);

    /// <inheritdoc/>
    public override string ToString() => Value.ToString(CultureInfo.InvariantCulture);
}

/// <summary>Identifies one device belonging to a Signal user.</summary>
public sealed record ProtocolAddress : IComparable<ProtocolAddress>
{
    /// <summary>Creates an address from the user name and device number.</summary>
    public ProtocolAddress(string name, DeviceId deviceId)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (deviceId.Value == 0)
            throw new ArgumentOutOfRangeException(nameof(deviceId), "Device ID is out of range.");
        Name = name;
        DeviceId = deviceId;
    }

    /// <summary>Gets the user's unique name, usually a service ID string.</summary>
    public string Name { get; }

    /// <summary>Gets the addressed device number.</summary>
    public DeviceId DeviceId { get; }

    /// <inheritdoc/>
    public int CompareTo(ProtocolAddress? other)
    {
        if (other is null)
            return 1;
        int nameOrder = Encoding.UTF8.GetBytes(Name).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(other.Name));
        return nameOrder != 0 ? nameOrder : DeviceId.CompareTo(other.DeviceId);
    }

    /// <inheritdoc/>
    public override string ToString() => $"{Name}.{DeviceId}";
}

/// <summary>Identifies the namespace of a Signal service ID.</summary>
public enum ServiceIdKind : byte
{
    /// <summary>An account identifier.</summary>
    Aci,
    /// <summary>A phone number identifier.</summary>
    Pni,
}

/// <summary>A UUID identifying a Signal account.</summary>
/// <param name="Uuid">The account UUID.</param>
public readonly record struct Aci(Guid Uuid)
{
    /// <summary>Converts a typed account identifier to a general service ID.</summary>
    public ServiceId ToServiceId() => new(ServiceIdKind.Aci, Uuid);

    /// <summary>Returns the account UUID in network byte order.</summary>
    public byte[] ToBinary() => ToServiceId().ToBinary();

    /// <summary>Returns the fixed-width service ID.</summary>
    public byte[] ToFixedWidthBinary() => ToServiceId().ToFixedWidthBinary();

    /// <summary>Parses an ACI in standard binary format.</summary>
    public static Aci? ParseBinary(ReadOnlySpan<byte> bytes) => ServiceId.ParseBinary(bytes)?.AsAci();

    /// <summary>Parses an ACI in fixed-width binary format.</summary>
    public static Aci? ParseFixedWidthBinary(ReadOnlySpan<byte> bytes) => ServiceId.ParseFixedWidthBinary(bytes)?.AsAci();

    /// <summary>Parses an ACI in standard string format.</summary>
    public static Aci? Parse(string input) => ServiceId.Parse(input)?.AsAci();

    /// <inheritdoc/>
    public override string ToString() => ToServiceId().ToString();
}

/// <summary>A UUID identifying a Signal phone number registration.</summary>
/// <param name="Uuid">The phone number UUID.</param>
public readonly record struct Pni(Guid Uuid)
{
    /// <summary>Converts a typed phone number identifier to a general service ID.</summary>
    public ServiceId ToServiceId() => new(ServiceIdKind.Pni, Uuid);

    /// <summary>Returns the standard binary service ID.</summary>
    public byte[] ToBinary() => ToServiceId().ToBinary();

    /// <summary>Returns the fixed-width service ID.</summary>
    public byte[] ToFixedWidthBinary() => ToServiceId().ToFixedWidthBinary();

    /// <summary>Parses a PNI in standard binary format.</summary>
    public static Pni? ParseBinary(ReadOnlySpan<byte> bytes) => ServiceId.ParseBinary(bytes)?.AsPni();

    /// <summary>Parses a PNI in fixed-width binary format.</summary>
    public static Pni? ParseFixedWidthBinary(ReadOnlySpan<byte> bytes) => ServiceId.ParseFixedWidthBinary(bytes)?.AsPni();

    /// <summary>Parses a PNI in standard string format.</summary>
    public static Pni? Parse(string input) => ServiceId.Parse(input)?.AsPni();

    /// <inheritdoc/>
    public override string ToString() => ToServiceId().ToString();
}

/// <summary>A UUID in one of the Signal service ID namespaces.</summary>
public readonly record struct ServiceId : IComparable<ServiceId>
{
    /// <summary>Creates a service ID from a namespace and a UUID.</summary>
    public ServiceId(ServiceIdKind kind, Guid uuid)
    {
        if (kind is not (ServiceIdKind.Aci or ServiceIdKind.Pni))
            throw new ArgumentOutOfRangeException(nameof(kind));
        Kind = kind;
        Uuid = uuid;
    }

    /// <summary>Gets the namespace of the ID.</summary>
    public ServiceIdKind Kind { get; }

    /// <summary>Gets the UUID without the namespace.</summary>
    public Guid Uuid { get; }

    /// <summary>Returns this identifier as an ACI if it belongs to the account namespace.</summary>
    public Aci? AsAci() => Kind == ServiceIdKind.Aci ? new Aci(Uuid) : null;

    /// <summary>Returns this identifier as a PNI if it belongs to the phone number namespace.</summary>
    public Pni? AsPni() => Kind == ServiceIdKind.Pni ? new Pni(Uuid) : null;

    /// <summary>Returns the standard variable-width binary service ID.</summary>
    public byte[] ToBinary() => Kind == ServiceIdKind.Aci ? Uuid.ToByteArray(bigEndian: true) : ToFixedWidthBinary();

    /// <summary>Returns a type byte followed by the UUID in network byte order.</summary>
    public byte[] ToFixedWidthBinary() => [(byte)Kind, .. Uuid.ToByteArray(bigEndian: true)];

    /// <summary>Parses a standard binary service ID, returning null if invalid.</summary>
    public static ServiceId? ParseBinary(ReadOnlySpan<byte> bytes) => bytes.Length switch
    {
        16 => new ServiceId(ServiceIdKind.Aci, new Guid(bytes, bigEndian: true)),
        17 when bytes[0] == (byte)ServiceIdKind.Pni => ParseFixedWidthBinary(bytes),
        _ => null,
    };

    /// <summary>Parses a fixed-width binary service ID, returning null if invalid.</summary>
    public static ServiceId? ParseFixedWidthBinary(ReadOnlySpan<byte> bytes) =>
        bytes.Length == 17 && bytes[0] <= (byte)ServiceIdKind.Pni
            ? new ServiceId((ServiceIdKind)bytes[0], new Guid(bytes[1..], bigEndian: true))
            : null;

    /// <summary>Parses a standard service ID string, returning null if invalid.</summary>
    public static ServiceId? Parse(string input)
    {
        bool isPni = input.StartsWith("PNI:", StringComparison.Ordinal);
        ReadOnlySpan<char> uuid = input.AsSpan(isPni ? 4 : 0);
        return uuid.Length == 36 && Guid.TryParseExact(uuid, "D", out Guid parsed)
            ? new ServiceId(isPni ? ServiceIdKind.Pni : ServiceIdKind.Aci, parsed)
            : null;
    }

    /// <summary>Addresses a device belonging to this service ID.</summary>
    public ProtocolAddress ToProtocolAddress(DeviceId deviceId) => new(ToString(), deviceId);

    /// <inheritdoc/>
    public int CompareTo(ServiceId other) => Kind == other.Kind ? Uuid.CompareTo(other.Uuid) : Kind.CompareTo(other.Kind);

    /// <inheritdoc/>
    public override string ToString() => Kind == ServiceIdKind.Aci ? Uuid.ToString("D") : $"PNI:{Uuid:D}";
}
