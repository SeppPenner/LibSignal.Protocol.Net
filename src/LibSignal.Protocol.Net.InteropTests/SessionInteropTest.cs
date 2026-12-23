// SPDX-License-Identifier: AGPL-3.0-only

#nullable enable

using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using LibSignal.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace LibSignal.Protocol.Net.InteropTests;

/// <summary>Exercises PQXDH and the post-quantum ratchet against official libsignal.</summary>
[TestClass]
public sealed class SessionInteropTest
{
    /// <summary>Checks that .NET can start a session using the official recipient's published bundle.</summary>
    [TestMethod]
    public async Task testDotNetInitiatesSession()
    {
        OfficialParty official = await OfficialParty.createAsync();
        var dotnet = new NetParty();
        InteropCiphertext first = await InitiateFromDotNetAsync(dotnet, official);
        await AssertPreKeyAsync(first);
    }

    /// <summary>Checks that official libsignal can start a session using the .NET recipient's published bundle.</summary>
    [TestMethod]
    public async Task testOfficialInitiatesSession()
    {
        OfficialParty official = await OfficialParty.createAsync();
        var dotnet = new NetParty();
        await official.processPreKeyBundleAsync(dotnet.Address, await dotnet.createPreKeyBundleAsync());
        byte[] plaintext = [0x00, 0x05, 0x80, 0xff];
        InteropCiphertext first = await official.encryptAsync(dotnet.Address, plaintext);
        CollectionAssert.AreEqual(plaintext, await dotnet.decryptAsync(official.Address, first));
        await AssertPreKeyAsync(first);
    }

    /// <summary>Alternates ratchet steps and delivers multiple messages out of order in both directions.</summary>
    [TestMethod]
    public async Task testRatchetInBothDirections()
    {
        OfficialParty official = await OfficialParty.createAsync();
        var dotnet = new NetParty();
        await InitiateFromDotNetAsync(dotnet, official);
        for (int round = 1; round <= 24; round++)
        {
            byte[] officialPlaintext = Encoding.UTF8.GetBytes($"Official ratchet message {round}");
            byte[] officialDelayed = Encoding.UTF8.GetBytes($"Official delayed message {round}");
            InteropCiphertext firstOfficial = await official.encryptAsync(dotnet.Address, officialDelayed);
            InteropCiphertext secondOfficial = await official.encryptAsync(dotnet.Address, officialPlaintext);
            CollectionAssert.AreEqual(officialPlaintext, await dotnet.decryptAsync(official.Address, secondOfficial));
            CollectionAssert.AreEqual(officialDelayed, await dotnet.decryptAsync(official.Address, firstOfficial));
            await AssertRatchetAsync(secondOfficial);

            byte[] netPlaintext = Encoding.UTF8.GetBytes($".NET ratchet message {round}");
            byte[] netDelayed = Encoding.UTF8.GetBytes($".NET delayed message {round}");
            InteropCiphertext firstNet = await dotnet.encryptAsync(official.Address, netDelayed);
            InteropCiphertext secondNet = await dotnet.encryptAsync(official.Address, netPlaintext);
            CollectionAssert.AreEqual(netPlaintext, await official.decryptAsync(dotnet.Address, secondNet));
            CollectionAssert.AreEqual(netDelayed, await official.decryptAsync(dotnet.Address, firstNet));
            await AssertRatchetAsync(secondNet);
        }
    }

    internal static async Task<InteropCiphertext> InitiateFromDotNetAsync(NetParty dotnet, OfficialParty official)
    {
        await dotnet.processPreKeyBundleAsync(official.Address, await official.createPreKeyBundleAsync());
        byte[] plaintext = [0x00, 0x03, 0x81, 0xfe];
        InteropCiphertext first = await dotnet.encryptAsync(official.Address, plaintext);
        CollectionAssert.AreEqual(plaintext, await official.decryptAsync(dotnet.Address, first));
        return first;
    }

    private static async Task AssertPreKeyAsync(InteropCiphertext first)
    {
        Assert.AreEqual((uint)CiphertextMessageType.PreKey, first.Type);
        var parsed = (PreKeySignalMessage)first.Parse();
        Assert.AreEqual((byte)4, parsed.MessageVersion);
        Assert.IsNotNull(parsed.KyberPreKeyId);
        Assert.IsTrue(parsed.KyberCiphertext.HasValue);
        await MessageInteropTest.AssertRoundTripAsync("preKey", first.Ciphertext);
    }

    private static async Task AssertRatchetAsync(InteropCiphertext ciphertext)
    {
        Assert.AreEqual((uint)CiphertextMessageType.Whisper, ciphertext.Type);
        var parsed = (SignalMessage)ciphertext.Parse();
        Assert.AreEqual((byte)4, parsed.MessageVersion);
        Assert.IsGreaterThan(0, parsed.PqRatchet.Length);
        await MessageInteropTest.AssertRoundTripAsync("signal", ciphertext.Ciphertext);
    }
}
