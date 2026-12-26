// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles/profile_utils.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Linq;
using System.Security.Cryptography;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Net;
using LibSignal.ZkGroup;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Protocol.Net.Tests.Net;

public sealed partial class SignalGrpcServiceTests
{
    private static readonly Aci DecodeAci = new(Guid.Parse("acacacac-acac-acac-acac-acacacacacac"));
    private static readonly byte[] DecodeKey = Enumerable.Repeat((byte)9, 32).ToArray();

    /// <summary>Round-trips three inputs of every size up to three complete v2 padding blocks.</summary>
    [TestMethod]
    public void OriginalProfilePaddingRoundTrip()
    {
        int seed = 0;
        const int block = 255;
        for (int length = 0; length <= 3 * block; length++)
        {
            for (int trial = 0; trial < 3; trial++)
            {
                var input = new byte[length];
                new Random(++seed).NextBytes(input);
                byte[] padded = SignalProfileData.PadV2(input);
                Assert.IsGreaterThan(length, padded.Length);
                Assert.AreEqual(0, padded.Length % block);
                Assert.IsTrue(SignalProfileData.UnpadV2(padded).SequenceEqual(input));
            }
        }
    }

    /// <summary>Checks each invalid v2 profile data shape and binding to its account.</summary>
    [TestMethod]
    [DataRow("protobuf", "Invalid profile protobuf.")]
    [DataRow("empty", "Missing profile padding.")]
    [DataRow("zero padding", "The profile declares zero padding.")]
    [DataRow("large padding", "The profile is shorter than its declared padding.")]
    [DataRow("padding value", "The profile contains an invalid padding byte.")]
    [DataRow("short tag", "Profile ciphertext is too short for its authentication tag.")]
    [DataRow("short nonce", "Profile ciphertext is too short for its nonce.")]
    [DataRow("invalid tag", "Profile ciphertext authentication failed.")]
    [DataRow("different account", "Profile ciphertext authentication failed.")]
    public void OriginalV2ProfileErrors(string scenario, string message)
    {
        var (reference, _) = SignalProfileData.Encode(DecodeAci, new ProfileKey(DecodeKey), ReferenceProfile(), null, null);
        Aci aci = DecodeAci;
        byte[] cipher = scenario switch
        {
            "protobuf" => ProfileCiphertext(SignalProfileData.PadV2(Enumerable.Repeat((byte)0xff, 13).ToArray())),
            "empty" => ProfileCiphertext([]),
            "zero padding" => ProfileCiphertext([1, 2, 3, 0]),
            "large padding" => ProfileCiphertext([1, 2, 3, 255]),
            "padding value" => ProfileCiphertext([1, 2, 255, 2]),
            "short tag" => [1, 2, 3],
            "short nonce" => AuthenticateShortPayload(),
            "invalid tag" => reference.Data.Select(value => (byte)~value).ToArray(),
            _ => reference.Data.ToByteArray(),
        };
        if (scenario == "different account")
            aci = new Aci(Guid.Parse("bdbdbdbd-bdbd-bdbd-bdbd-bdbdbdbdbdbd"));
        var response = new Profile.ProfileResult
        {
            AccountInfo = SampleProfileAccount(), Data = ByteString.CopyFrom(cipher), PaymentAddress = reference.PaymentAddress,
        };
        var error = Assert.ThrowsExactly<SignalProfileDecodeException>(() =>
            SignalProfileData.Decode(aci, new ProfileKey(DecodeKey), response, AvatarUrls));
        Assert.AreEqual(message, error.Message);
        if (scenario == "protobuf")
            Assert.IsInstanceOfType<InvalidProtocolBufferException>(error.InnerException);

        static byte[] AuthenticateShortPayload()
        {
            byte[] keys = HKDF.Expand(HashAlgorithmName.SHA256, DecodeKey, 64, "20261123 Profilesv2 data"u8.ToArray());
            byte[] input = [.. DecodeAci.ToFixedWidthBinary(), 1, 2];
            byte[] tag = HMACSHA256.HashData(keys.AsSpan(32), input);
            return [1, 2, .. tag];
        }
    }

    /// <summary>Checks authentication of every legacy encrypted field and each invalid UTF-8 field.</summary>
    [TestMethod]
    [DataRow("Name", false)]
    [DataRow("About", false)]
    [DataRow("AboutEmoji", false)]
    [DataRow("PhoneNumberSharing", false)]
    [DataRow("PaymentAddress", false)]
    [DataRow("Name", true)]
    [DataRow("About", true)]
    [DataRow("AboutEmoji", true)]
    public void OriginalV1ProfileFieldErrors(string field, bool invalidUtf8)
    {
        var (request, _) = SignalProfileData.Encode(DecodeAci, new ProfileKey(DecodeKey), ReferenceProfile(), null, null);
        var response = LegacyProfile(request);
        ByteString Mutate(ByteString reference, int size) => invalidUtf8
            ? EncryptLegacy(InvalidUtf8(size))
            : ByteString.CopyFrom(reference.Select(value => (byte)~value).ToArray());
        switch (field)
        {
            case "Name": response.Name = Mutate(response.Name, 257); break;
            case "About": response.About = Mutate(response.About, 512); break;
            case "AboutEmoji": response.AboutEmoji = Mutate(response.AboutEmoji, 32); break;
            case "PhoneNumberSharing": response.PhoneNumberSharing = Mutate(response.PhoneNumberSharing, 1); break;
            case "PaymentAddress": response.PaymentAddress = Mutate(response.PaymentAddress, 554); break;
        }

        var error = Assert.ThrowsExactly<SignalProfileDecodeException>(() =>
            SignalProfileData.Decode(new ProfileKey(DecodeKey), response, AvatarUrls));
        Assert.AreEqual(invalidUtf8 ? $"Invalid UTF-8 in legacy profile field {field}." : $"Legacy profile field {field} authentication failed.",
            error.Message);

        static byte[] InvalidUtf8(int size)
        {
            var bytes = new byte[size];
            bytes[0] = 255;
            return bytes;
        }
    }

    /// <summary>Checks the original noncanonical profile boolean and both legacy payment length failures.</summary>
    [TestMethod]
    [DataRow("boolean", "Invalid phone number sharing flag.")]
    [DataRow("short length", "Missing profile payment address length.")]
    [DataRow("claimed length", "Truncated profile payment address. Expected 1024 bytes and received 0.")]
    public void OriginalLegacyBooleanAndLength(string scenario, string message)
    {
        var (request, _) = SignalProfileData.Encode(DecodeAci, new ProfileKey(DecodeKey), ReferenceProfile(), null, null);
        var response = LegacyProfile(request);
        if (scenario == "boolean")
            response.PhoneNumberSharing = EncryptLegacy([255]);
        else
            response.PaymentAddress = EncryptLegacy(scenario == "short length" ? [255] : [0, 4, 0, 0]);
        var error = Assert.ThrowsExactly<SignalProfileDecodeException>(() =>
            SignalProfileData.Decode(new ProfileKey(DecodeKey), response, AvatarUrls));
        Assert.AreEqual(message, error.Message);
        if (scenario == "boolean")
            return;

        var v2 = new Profile.ProfileResult
        {
            Data = request.Data, AccountInfo = response.AccountInfo, PaymentAddress = response.PaymentAddress,
        };
        error = Assert.ThrowsExactly<SignalProfileDecodeException>(() =>
            SignalProfileData.Decode(DecodeAci, new ProfileKey(DecodeKey), v2, AvatarUrls));
        Assert.AreEqual(message, error.Message);
    }

    private static SignalProfile ReferenceProfile() => new("a name", "family name", "A bout", "X", AvatarCdn + "abcd", true,
        ByteString.CopyFrom([4]), []);

    private static byte[] ProfileCiphertext(byte[] plaintext) => SignalProfileData.EncodeV2(DecodeAci, DecodeKey, plaintext, new byte[16]);

    private static ByteString EncryptLegacy(byte[] plaintext)
    {
        byte[] nonce = new byte[12];
        var (ciphertext, tag) = Aes256Gcm.Encrypt(plaintext, DecodeKey, nonce);
        return ByteString.CopyFrom([.. nonce, .. ciphertext, .. tag]);
    }

    private static Profile.LegacyProfileResult LegacyProfile(Profile.SetProfileRequest request) => new()
    {
        AccountInfo = SampleProfileAccount(), Name = request.V1Request.Name, About = request.V1Request.About,
        AboutEmoji = request.V1Request.AboutEmoji, PhoneNumberSharing = request.V1Request.PhoneNumberSharing,
        AvatarUrl = AvatarCdn + "abcd", PaymentAddress = request.PaymentAddress,
    };
}
