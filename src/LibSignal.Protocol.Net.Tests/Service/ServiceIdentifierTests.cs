// SPDX-License-Identifier: AGPL-3.0-only
// Port of lib/libsignal-service/src/test/java/org/whispersystems/signalservice/api/push/ServiceIdTests.kt (Signal-Android v8.40.2).

#nullable enable

using System;
using LibSignal.Core;
using LibSignal.Service;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.Tests.Service;

/// <summary>Tests the Android service's general and typed identifier parsing rules.</summary>
[TestClass]
public sealed class ServiceIdentifierTests
{
    private static readonly Guid Uuid = new("97a59077-a443-491a-b12c-9063af57a49e");
    private static readonly Aci Aci = new(Uuid);
    private static readonly Pni Pni = new(Uuid);

    /// <summary>Parses the two namespaces from their textual wire representations.</summary>
    [TestMethod]
    public void GeneralText()
    {
        Assert.IsNull(ServiceIdentifiers.Parse(null));
        Assert.IsNull(ServiceIdentifiers.Parse(""));
        Assert.IsNull(ServiceIdentifiers.Parse("asdf"));
        Assert.AreEqual(Aci.ToServiceId(), ServiceIdentifiers.Parse(Aci.ToString()));
        Assert.AreEqual(Pni.ToServiceId(), ServiceIdentifiers.Parse(Pni.ToString()));
    }

    /// <summary>Parses both valid binary encodings and rejects malformed bytes.</summary>
    [TestMethod]
    public void GeneralBytes()
    {
        Assert.IsNull(ServiceIdentifiers.Parse(null, (byte[]?)null));
        Assert.IsNull(ServiceIdentifiers.Parse(null, []));
        Assert.IsNull(ServiceIdentifiers.Parse(null, [1, 2, 3]));
        Assert.AreEqual(Aci.ToServiceId(), ServiceIdentifiers.Parse(null, Aci.ToBinary()));
        Assert.AreEqual(Pni.ToServiceId(), ServiceIdentifiers.Parse(null, Pni.ToBinary()));
        Assert.AreEqual(Aci.ToServiceId(), ServiceIdentifiers.Parse(null, Aci.ToFixedWidthBinary()));
        Assert.AreEqual(Pni.ToServiceId(), ServiceIdentifiers.Parse(null, Pni.ToFixedWidthBinary()));
    }

    /// <summary>Rejects PNI text for a field requiring an ACI.</summary>
    [TestMethod]
    public void AciText()
    {
        Assert.IsNull(ServiceIdentifiers.ParseAci(null));
        Assert.IsNull(ServiceIdentifiers.ParseAci(""));
        Assert.IsNull(ServiceIdentifiers.ParseAci("asdf"));
        Assert.IsNull(ServiceIdentifiers.ParseAci(Pni.ToString()));
        Assert.AreEqual(Aci, ServiceIdentifiers.ParseAci(Aci.ToString()));
    }

    /// <summary>Parses fixed-width and standard ACIs with explicit namespace checking.</summary>
    [TestMethod]
    public void AciBytes()
    {
        Assert.IsNull(ServiceIdentifiers.ParseAci(null, (byte[]?)null));
        Assert.IsNull(ServiceIdentifiers.ParseAci(null, []));
        Assert.IsNull(ServiceIdentifiers.ParseAci(null, [1, 2, 3]));
        Assert.IsNull(ServiceIdentifiers.ParseAci(null, Pni.ToBinary()));
        Assert.AreEqual(Aci, ServiceIdentifiers.ParseAci(null, Uuid.ToByteArray(bigEndian: true)));
        Assert.AreEqual(Aci, ServiceIdentifiers.ParseAci(null, Aci.ToBinary()));
        Assert.AreEqual(Aci, ServiceIdentifiers.ParseAci(null, Aci.ToFixedWidthBinary()));
    }

    /// <summary>Parses a legacy bare UUID only when the field supplies the PNI namespace.</summary>
    [TestMethod]
    public void PniText()
    {
        Assert.IsNull(ServiceIdentifiers.ParsePni(null));
        Assert.IsNull(ServiceIdentifiers.ParsePni(""));
        Assert.IsNull(ServiceIdentifiers.ParsePni("asdf"));
        Assert.AreEqual(Pni, ServiceIdentifiers.ParsePni(Aci.ToString()));
        Assert.AreEqual(Pni, ServiceIdentifiers.ParsePni(Pni.ToString()));
    }

    /// <summary>Parses a bare binary UUID and rejects binary data explicitly identifying an ACI.</summary>
    [TestMethod]
    public void PniBytes()
    {
        Assert.IsNull(ServiceIdentifiers.ParsePni(null, (byte[]?)null));
        Assert.IsNull(ServiceIdentifiers.ParsePni(null, []));
        Assert.IsNull(ServiceIdentifiers.ParsePni(null, [1, 2, 3]));
        Assert.IsNull(ServiceIdentifiers.ParsePni(null, Aci.ToFixedWidthBinary()));
        Assert.AreEqual(Pni, ServiceIdentifiers.ParsePni(null, Uuid.ToByteArray(bigEndian: true)));
        Assert.AreEqual(Pni, ServiceIdentifiers.ParsePni(null, Pni.ToBinary()));
    }

    /// <summary>Requires the PNI prefix when the wire field is not implicitly a phone number identifier.</summary>
    [TestMethod]
    public void PrefixedPni()
    {
        Assert.IsNull(ServiceIdentifiers.ParsePrefixedPni(null));
        Assert.IsNull(ServiceIdentifiers.ParsePrefixedPni(""));
        Assert.IsNull(ServiceIdentifiers.ParsePrefixedPni("asdf"));
        Assert.IsNull(ServiceIdentifiers.ParsePrefixedPni(Aci.ToString()));
        Assert.AreEqual(Pni, ServiceIdentifiers.ParsePrefixedPni(Pni.ToString()));
    }
}
