// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/net/chat/src/grpc/profiles/profile_utils.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Google.Protobuf;
using LibSignal.Core;
using LibSignal.Crypto;
using LibSignal.Protocol;
using LibSignal.ZkGroup;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Profile = LibSignal.Net.Grpc.Profile;

namespace LibSignal.Net;

internal static class SignalProfileData
{
    private const int PaddingBlockSize = 255;
    private const int NonceSize = 16;
    private const int MacSize = 32;
    private const int LegacyOverhead = Aes256Gcm.NonceSize + Aes256Gcm.TagSize;
    private static readonly UTF8Encoding Utf8 = new(false, true);

    internal static (Profile.SetProfileRequest Request, ByteString Hash) Encode(Aci aci, ProfileKey key, SignalProfile profile,
        ByteString? expectedHash, ProfileKeyVersion? expectedVersion, RandomNumberGenerator? random = null)
    {
        byte[] rawKey = key.Serialize();
        try
        {
            var data = new Profile.PlaintextProfileData
            {
                GivenName = profile.GivenName, FamilyName = profile.FamilyName, About = profile.About,
                AboutEmoji = profile.AboutEmoji, AvatarUrl = profile.AvatarUrl ?? "",
                PhoneNumberSharing = profile.PhoneNumberSharing!.Value,
            };
            byte[] plaintext = PadV2(data.ToByteArray());
            var encrypted = EncodeV2(aci, rawKey, plaintext, GenerateNonce(NonceSize, random));
            var request = new Profile.SetProfileRequest
            {
                Version = ByteString.CopyFrom(key.GetVersion(aci).Bytes),
                Data = ByteString.CopyFrom(encrypted),
                ExpectedCurrentDataHash = expectedHash ?? ByteString.Empty,
                ExpectedCurrentVersion = expectedVersion is null ? ByteString.Empty : ByteString.CopyFrom(expectedVersion.Bytes),
                Commitment = ByteString.CopyFrom(key.GetCommitment(aci).Serialize()),
                PaymentAddress = profile.PaymentAddress is null ? ByteString.Empty : EncodePayment(rawKey, profile.PaymentAddress, random),
                V1Request = new Profile.SetProfileV1Request
                {
                    Name = EncodeLegacyString(rawKey, data.FamilyName.Length == 0 ? data.GivenName : data.GivenName + '\0' + data.FamilyName,
                        [81, 285], random),
                    AvatarChange = data.AvatarUrl.Length == 0 ? Profile.SetProfileV1Request.Types.AvatarChange.Clear :
                        Profile.SetProfileV1Request.Types.AvatarChange.Unchanged,
                    AboutEmoji = EncodeLegacyString(rawKey, data.AboutEmoji, [60], random),
                    About = EncodeLegacyString(rawKey, data.About, [156, 282, 540], random),
                    PhoneNumberSharing = EncodeLegacy(rawKey, [data.PhoneNumberSharing ? (byte)1 : (byte)0], 29, random),
                },
            };
            request.BadgeIds.AddRange(profile.BadgeIds ?? []);
            return (request, ByteString.CopyFrom(SHA256.HashData(encrypted)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }
    }

    internal static FetchedSignalProfile Decode(Aci aci, ProfileKey key, Profile.ProfileResult response, AvatarCdnUrlValidation avatarUrls)
    {
        var account = response.AccountInfo ?? throw new InvalidDataException("Missing profile account information.");
        byte[] rawKey = key.Serialize();
        try
        {
            var hash = ByteString.CopyFrom(SHA256.HashData(response.Data.Span));
            var etag = response.Etag.Length == 10 && response.Etag.Span.SequenceEqual(ComputeEtag(response)) ? response.Etag : null;
            Profile.PlaintextProfileData data;
            try
            {
                data = Profile.PlaintextProfileData.Parser.ParseFrom(DecodeV2(aci, rawKey, response.Data.Span));
            }
            catch (InvalidProtocolBufferException error)
            {
                throw new SignalProfileDecodeException("Invalid profile protobuf.", error);
            }
            var profile = new SignalProfile(data.GivenName, data.FamilyName, data.About, data.AboutEmoji,
                data.AvatarUrl.Length == 0 ? null : data.AvatarUrl, data.PhoneNumberSharing,
                DecodePayment(rawKey, response.PaymentAddress), Array.AsReadOnly(account.BadgeIds.ToArray()));
            return BuildFetched(profile, account, etag, hash, avatarUrls);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }
    }

    internal static FetchedSignalProfile Decode(ProfileKey key, Profile.LegacyProfileResult response, AvatarCdnUrlValidation avatarUrls)
    {
        var account = response.AccountInfo ?? throw new InvalidDataException("Missing profile account information.");
        byte[] rawKey = key.Serialize();
        try
        {
            string[] name = DecodeLegacyString(rawKey, response.Name, nameof(response.Name)).Split('\0', 2);
            byte[] sharing = DecodeLegacy(rawKey, response.PhoneNumberSharing, nameof(response.PhoneNumberSharing));
            var profile = new SignalProfile(name[0], name.Length == 2 ? name[1] : "",
                DecodeLegacyString(rawKey, response.About, nameof(response.About)),
                DecodeLegacyString(rawKey, response.AboutEmoji, nameof(response.AboutEmoji)),
                response.AvatarUrl.Length == 0 ? null : response.AvatarUrl,
                sharing switch { [] => null, [0] => false, [1] => true, _ => throw new SignalProfileDecodeException("Invalid phone number sharing flag.") },
                DecodePayment(rawKey, response.PaymentAddress), Array.AsReadOnly(account.BadgeIds.ToArray()));
            return BuildFetched(profile, account, null, null, avatarUrls);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
        }
    }

    private static FetchedSignalProfile BuildFetched(SignalProfile profile, Profile.AccountInfo account, ByteString? etag,
        ByteString? hash, AvatarCdnUrlValidation avatarUrls)
    {
        if (account.UnidentifiedAccessKeyFingerprint.Length is not (0 or 32))
            throw new InvalidDataException("Invalid unidentified access key fingerprint.");
        IdentityKey identity = SignalGrpcClient.ParsePreKey("identityKey", () => IdentityKey.Deserialize(account.IdentityKey.Span));
        return new FetchedSignalProfile(Validate(profile, avatarUrls, sanitize: true), etag, hash, identity,
            account.UnidentifiedAccessKeyFingerprint.IsEmpty ? null : account.UnidentifiedAccessKeyFingerprint,
            account.UnrestrictedUnidentifiedAccess);
    }

    internal static SignalProfile Validate(SignalProfile profile, AvatarCdnUrlValidation avatarUrls, bool sanitize)
    {
        var issues = new List<string>();
        SignalProfile cleaned = Sanitize(profile, avatarUrls, issues);
        if (issues.Count == 0)
            return cleaned;
        if (!sanitize)
            throw new ArgumentException(issues[0], nameof(profile));
        foreach (string issue in issues)
            Trace.TraceWarning($"Incoming profile was invalid: {issue}");
        return cleaned;
    }

    internal static SignalProfile Sanitize(SignalProfile profile, AvatarCdnUrlValidation avatarUrls, ICollection<string> issues)
    {
        string CheckField(string value, int limit, string field) =>
            CheckLength(Utf8.GetByteCount(value), limit, field) ? value : "";

        bool CheckLength(int length, int limit, string field)
        {
            if (length <= limit)
                return true;
            issues.Add($"Profile field {field} was {length} bytes ({limit} is the maximum).");
            return false;
        }

        string givenName = CheckField(profile.GivenName, 128, nameof(profile.GivenName));
        string familyName = CheckField(profile.FamilyName, 128, nameof(profile.FamilyName));
        string about = CheckField(profile.About, 512, nameof(profile.About));
        string aboutEmoji = CheckField(profile.AboutEmoji, 32, nameof(profile.AboutEmoji));
        var payment = profile.PaymentAddress;
        if (payment is not null && !CheckLength(payment.Length, 550, nameof(profile.PaymentAddress)))
            payment = null;
        string? avatar = profile.AvatarUrl;
        if (avatar is not null)
        {
            bool validUrl = avatarUrls.IsValid(avatar);
            if (!validUrl)
                issues.Add("Invalid profile avatar URL.");
            if (!CheckLength(Utf8.GetByteCount(avatar), 128, nameof(profile.AvatarUrl)) || !validUrl)
                avatar = null;
        }
        return profile with { GivenName = givenName, FamilyName = familyName, About = about, AboutEmoji = aboutEmoji,
            AvatarUrl = avatar, PaymentAddress = payment };
    }

    internal static byte[] EncodeV2(Aci aci, ReadOnlySpan<byte> key, byte[] plaintext, byte[] nonce)
    {
        Span<byte> keys = stackalloc byte[64];
        HKDF.Expand(HashAlgorithmName.SHA256, key, keys, "20261123 Profilesv2 data"u8);
        try
        {
            byte[] ciphertext = TransformCtr(keys[..32], nonce, plaintext);
            byte[] result = new byte[ciphertext.Length + NonceSize + MacSize];
            ciphertext.CopyTo(result, 0);
            nonce.CopyTo(result, ciphertext.Length);
            ComputeMac(aci, keys[32..], result.AsSpan(0, result.Length - MacSize), result.AsSpan(^MacSize));
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    internal static byte[] PadV2(ReadOnlySpan<byte> plaintext)
    {
        byte padding = (byte)(PaddingBlockSize - plaintext.Length % PaddingBlockSize);
        var buffer = new byte[plaintext.Length + padding];
        plaintext.CopyTo(buffer);
        buffer.AsSpan(^padding).Fill(padding);
        return buffer;
    }

    internal static ReadOnlySpan<byte> UnpadV2(ReadOnlySpan<byte> padded)
    {
        if (padded.IsEmpty)
            throw new SignalProfileDecodeException("Missing profile padding.");
        int padding = padded[^1];
        if (padding == 0)
            throw new SignalProfileDecodeException("The profile declares zero padding.");
        if (padding > padded.Length)
            throw new SignalProfileDecodeException("The profile is shorter than its declared padding.");
        if (padded[^padding..].ContainsAnyExcept((byte)padding))
            throw new SignalProfileDecodeException("The profile contains an invalid padding byte.");
        return padded[..^padding];
    }

    private static byte[] DecodeV2(Aci aci, ReadOnlySpan<byte> key, ReadOnlySpan<byte> encrypted)
    {
        if (encrypted.Length < MacSize)
            throw new SignalProfileDecodeException("Profile ciphertext is too short for its authentication tag.");
        Span<byte> keys = stackalloc byte[64];
        HKDF.Expand(HashAlgorithmName.SHA256, key, keys, "20261123 Profilesv2 data"u8);
        try
        {
            Span<byte> tag = stackalloc byte[MacSize];
            ReadOnlySpan<byte> ciphertextAndNonce = encrypted[..^MacSize];
            ComputeMac(aci, keys[32..], ciphertextAndNonce, tag);
            if (!CryptographicOperations.FixedTimeEquals(tag, encrypted[^MacSize..]))
                throw new SignalProfileDecodeException("Profile ciphertext authentication failed.");
            if (ciphertextAndNonce.Length < NonceSize)
                throw new SignalProfileDecodeException("Profile ciphertext is too short for its nonce.");
            byte[] padded = TransformCtr(keys[..32], ciphertextAndNonce[^NonceSize..], ciphertextAndNonce[..^NonceSize].ToArray());
            return UnpadV2(padded).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    private static byte[] TransformCtr(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, byte[] data)
    {
        var cipher = new BufferedBlockCipher(new SicBlockCipher(new AesEngine()));
        cipher.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));
        return cipher.DoFinal(data);
    }

    private static void ComputeMac(Aci aci, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, Span<byte> output)
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        mac.AppendData(aci.ToFixedWidthBinary());
        mac.AppendData(input);
        mac.GetHashAndReset(output);
    }

    internal static byte[] ComputeEtag(Profile.ProfileResult result)
    {
        var account = result.AccountInfo ?? new Profile.AccountInfo();
        var count = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(count, account.BadgeIds.Count);
        var badges = account.BadgeIds.Select(Utf8.GetBytes).ToArray();
        Array.Sort(badges, (first, second) => first.AsSpan().SequenceCompareTo(second));
        return ComputeEtagTuple(
        [
            result.Data.Memory, result.PaymentAddress.Memory, account.IdentityKey.Memory,
            account.UnidentifiedAccessKeyFingerprint.Memory, new byte[] { account.UnrestrictedUnidentifiedAccess ? (byte)1 : (byte)0 },
            count, .. badges.Select(badge => (ReadOnlyMemory<byte>)badge),
        ]);
    }

    internal static byte[] ComputeEtagTuple(ReadOnlySpan<ReadOnlyMemory<byte>> parts)
    {
        var hash = new CShakeDigest(256, "TupleHash"u8.ToArray(), "ProfileETag/v1"u8.ToArray());
        Span<byte> length = stackalloc byte[9];
        foreach (ReadOnlyMemory<byte> element in parts)
        {
            BinaryPrimitives.WriteUInt64BigEndian(length[1..], (ulong)element.Length * 8);
            int start = 1;
            while (start < 8 && length[start] == 0)
                start++;
            length[start - 1] = (byte)(9 - start);
            hash.BlockUpdate(length[(start - 1)..]);
            hash.BlockUpdate(element.Span);
        }
        hash.BlockUpdate([80, 1]);
        var etag = new byte[10];
        hash.OutputFinal(etag);
        return etag;
    }

    private static ByteString EncodeLegacyString(ReadOnlySpan<byte> key, string value, ReadOnlySpan<int> sizes, RandomNumberGenerator? random)
    {
        byte[] encoded = Utf8.GetBytes(value);
        int size = encoded.Length + LegacyOverhead;
        foreach (int candidate in sizes)
            if (candidate >= size)
                return EncodeLegacy(key, encoded, candidate, random);
        return EncodeLegacy(key, encoded, size, random);
    }

    private static ByteString EncodeLegacy(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input, int length, RandomNumberGenerator? random)
    {
        var padded = new byte[length - LegacyOverhead];
        input.CopyTo(padded);
        byte[] nonce = GenerateNonce(Aes256Gcm.NonceSize, random);
        var (ciphertext, tag) = Aes256Gcm.Encrypt(padded, key, nonce);
        return ByteString.CopyFrom([.. nonce, .. ciphertext, .. tag]);
    }

    private static byte[] GenerateNonce(int length, RandomNumberGenerator? random)
    {
        if (random is null)
            return RandomNumberGenerator.GetBytes(length);
        var nonce = new byte[length];
        random.GetBytes(nonce);
        return nonce;
    }

    private static ByteString EncodePayment(ReadOnlySpan<byte> key, ByteString payment, RandomNumberGenerator? random)
    {
        var input = new byte[4 + payment.Length];
        BinaryPrimitives.WriteInt32LittleEndian(input, payment.Length);
        payment.Span.CopyTo(input.AsSpan(4));
        return EncodeLegacy(key, input, 582, random);
    }

    private static byte[] DecodeLegacy(ReadOnlySpan<byte> key, ByteString ciphertext, string field)
    {
        if (ciphertext.IsEmpty)
            return [];
        if (ciphertext.Length < LegacyOverhead)
            throw new SignalProfileDecodeException($"Truncated legacy profile field {field}.");
        try
        {
            return Aes256Gcm.Decrypt(ciphertext.Span[Aes256Gcm.NonceSize..^Aes256Gcm.TagSize], key,
                ciphertext.Span[..Aes256Gcm.NonceSize], ciphertext.Span[^Aes256Gcm.TagSize..]);
        }
        catch (CryptographicException error)
        {
            throw new SignalProfileDecodeException($"Legacy profile field {field} authentication failed.", error);
        }
    }

    private static string DecodeLegacyString(ReadOnlySpan<byte> key, ByteString ciphertext, string field)
    {
        byte[] plaintext = DecodeLegacy(key, ciphertext, field);
        try
        {
            return Utf8.GetString(plaintext.AsSpan().TrimEnd((byte)0));
        }
        catch (DecoderFallbackException error)
        {
            throw new SignalProfileDecodeException($"Invalid UTF-8 in legacy profile field {field}.", error);
        }
    }

    private static ByteString? DecodePayment(ReadOnlySpan<byte> key, ByteString ciphertext)
    {
        if (ciphertext.IsEmpty)
            return null;
        ReadOnlySpan<byte> plaintext = DecodeLegacy(key, ciphertext, "PaymentAddress");
        if (plaintext.Length < 4)
            throw new SignalProfileDecodeException("Missing profile payment address length.");
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(plaintext);
        if (length > plaintext.Length - 4)
            throw new SignalProfileDecodeException($"Truncated profile payment address. Expected {length} bytes and received {plaintext.Length - 4}.");
        return length == 0 ? null : ByteString.CopyFrom(plaintext.Slice(4, (int)length));
    }
}
