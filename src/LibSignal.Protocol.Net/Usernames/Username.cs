// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/usernames/src/username.rs, rust/usernames/src/constants.rs and rust/usernames/src/error.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using LibSignal.Crypto.Ristretto;
using LibSignal.Poksho;

namespace LibSignal.Usernames;

/// <summary>A username validation failure.</summary>
public enum UsernameError
{
    /// <summary>The period separating the nickname and discriminator is missing.</summary>
    MissingSeparator,
    /// <summary>The nickname is empty.</summary>
    NicknameCannotBeEmpty,
    /// <summary>The nickname begins with a digit.</summary>
    NicknameCannotStartWithDigit,
    /// <summary>The nickname contains a character outside its ASCII alphabet.</summary>
    BadNicknameCharacter,
    /// <summary>The nickname is shorter than the requested minimum.</summary>
    NicknameTooShort,
    /// <summary>The nickname exceeds the permitted length.</summary>
    NicknameTooLong,
    /// <summary>The discriminator is empty.</summary>
    DiscriminatorCannotBeEmpty,
    /// <summary>The discriminator is zero.</summary>
    DiscriminatorCannotBeZero,
    /// <summary>The discriminator needs at least two digits.</summary>
    DiscriminatorCannotBeSingleDigit,
    /// <summary>The discriminator has extra leading zeros.</summary>
    DiscriminatorCannotHaveLeadingZeros,
    /// <summary>The discriminator contains a character other than an ASCII digit.</summary>
    BadDiscriminatorCharacter,
    /// <summary>The discriminator does not fit in an unsigned 64-bit integer.</summary>
    DiscriminatorTooLarge,
}

/// <summary>A malformed Signal username.</summary>
public sealed class UsernameFormatException : FormatException
{
    internal UsernameFormatException(UsernameError error) : base($"Invalid Signal username ({error}).") => Error = error;

    /// <summary>The field validation failure.</summary>
    public UsernameError Error { get; }
}

/// <summary>The inclusive nickname lengths used when choosing a new username.</summary>
public sealed class NicknameLimits
{
    /// <summary>Creates nickname limits. The maximum may be at most 48 characters.</summary>
    public NicknameLimits(int minimum = 3, int maximum = 32)
    {
        if (minimum < 0 || minimum >= maximum || maximum > Username.MaximumNicknameLength)
            throw new ArgumentOutOfRangeException(nameof(maximum), "Expected 0 <= minimum < maximum <= 48.");
        Minimum = minimum;
        Maximum = maximum;
    }

    /// <summary>The inclusive minimum nickname length.</summary>
    public int Minimum { get; }

    /// <summary>The inclusive maximum nickname length.</summary>
    public int Maximum { get; }

    internal void Validate(int length)
    {
        if (length < Minimum)
            throw new UsernameFormatException(UsernameError.NicknameTooShort);
        if (length > Maximum)
            throw new UsernameFormatException(UsernameError.NicknameTooLong);
    }
}

/// <summary>A Signal username consisting of a nickname and a numeric discriminator.</summary>
public sealed class Username
{
    internal static readonly RistrettoPoint[] Generators =
    [
        RistrettoPoint.Decode(Convert.FromHexString("60b993663a3daecc4c852f533547e305388c2a50a58393ea277de4abf3de543a")),
        RistrettoPoint.Decode(Convert.FromHexString("f2b6f1c826fa3640206f3b58b2286bdefdfda6a54ff902f204a72de737d26157")),
        RistrettoPoint.Decode(Convert.FromHexString("0606bd3abfce4e9617d448fb2caeb6cc028ec9a2b62b10b3d9eb2948da6f3f53")),
    ];

    private static readonly Statement ProofStatement = MakeStatement();
    private static readonly NicknameLimits DefaultLimits = new();
    private static readonly (int Start, int End, int Count)[] CandidateRanges =
        [(1, 100, 4), (100, 1000, 3), (1000, 10000, 3), (10000, 100000, 2),
         (100000, 1000000, 2), (1000000, 10000000, 2), (10000000, 100000000, 2), (100000000, 1000000000, 2)];

    private readonly Scalar[] scalars;

    private Username(string nickname, ulong discriminator, Scalar[] scalars) =>
        (Nickname, Discriminator, this.scalars) = (nickname, discriminator, scalars);

    /// <summary>The maximum nickname length allowed by the hash encoding.</summary>
    public const int MaximumNicknameLength = 48;

    /// <summary>The case-preserved nickname.</summary>
    public string Nickname { get; }

    /// <summary>The numeric discriminator.</summary>
    public ulong Discriminator { get; }

    /// <summary>Parses an existing username using the protocol's hard length limit.</summary>
    public static Username Parse(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        int separator = value.LastIndexOf('.');
        if (separator < 0)
            throw new UsernameFormatException(UsernameError.MissingSeparator);
        return FromPartsCore(value[..separator], value.AsSpan(separator + 1));
    }

    /// <summary>Creates a username and checks the nickname against the requested length limits.</summary>
    public static Username FromParts(string nickname, ReadOnlySpan<char> discriminator, NicknameLimits? limits = null)
    {
        var result = FromPartsCore(nickname, discriminator);
        (limits ?? DefaultLimits).Validate(nickname.Length);
        return result;
    }

    /// <summary>Generates unique username candidates with the upstream discriminator range distribution.</summary>
    public static string[] GenerateCandidates(string nickname, NicknameLimits? limits = null)
    {
        ValidatePrefix(nickname);
        ValidateCharacters(nickname);
        (limits ?? DefaultLimits).Validate(nickname.Length);

        var results = new List<string>(20);
        var chosen = new HashSet<int>();
        foreach (var (start, end, count) in CandidateRanges)
        {
            int target = results.Count + count;
            while (results.Count < target)
            {
                int next = RandomNumberGenerator.GetInt32(start, end);
                if (chosen.Add(next))
                    results.Add(Format(nickname, (ulong)next));
            }
        }
        return results.ToArray();
    }

    /// <summary>Returns the case-insensitive 32-byte Signal username hash.</summary>
    public byte[] Hash() => RistrettoPoint.MultiscalarMultiply(scalars, Generators).Encode();

    /// <summary>Proves knowledge of the username behind its public hash.</summary>
    public byte[] GenerateProof() => GenerateProof(RandomNumberGenerator.GetBytes(32));

    /// <summary>Proves knowledge of the username behind its hash using 32 bytes of fresh randomness.</summary>
    public byte[] GenerateProof(ReadOnlySpan<byte> randomness)
    {
        var point = RistrettoPoint.MultiscalarMultiply(scalars, Generators);
        var witnesses = new Dictionary<string, Scalar>
        {
            ["username_sha_scalar"] = scalars[0], ["nickname_scalar"] = scalars[1], ["discriminator_scalar"] = scalars[2],
        };
        return ProofStatement.Prove(witnesses, ProofPoints(point), point.Encode(), randomness);
    }

    /// <summary>Verifies a proof of knowledge for a canonical username hash.</summary>
    public static bool VerifyProof(ReadOnlySpan<byte> proof, ReadOnlySpan<byte> hash) =>
        RistrettoPoint.TryDecode(hash, out var point) && ProofStatement.Verify(proof, ProofPoints(point), hash);

    /// <summary>Returns the original nickname and its discriminator padded to at least two digits.</summary>
    public override string ToString() => Format(Nickname, Discriminator);

    private static Username FromPartsCore(string nickname, ReadOnlySpan<char> discriminator)
    {
        ValidatePrefix(nickname);
        ulong suffix = ParseDiscriminator(discriminator);
        ValidateCharacters(nickname);
        if (nickname.Length > MaximumNicknameLength)
            throw new UsernameFormatException(UsernameError.NicknameTooLong);
        var lower = nickname.ToLowerInvariant();
        Span<byte> data = stackalloc byte[lower.Length + 9];
        Encoding.ASCII.GetBytes(lower, data);
        data[lower.Length] = 0;
        BinaryPrimitives.WriteUInt64BigEndian(data[^8..], suffix);
        Span<byte> digest = stackalloc byte[64];
        SHA512.HashData(data, digest);
        return new(nickname, suffix, [Scalar.FromBytesModOrderWide(digest), EncodeNickname(lower), Scalar.FromUInt64(suffix)]);
    }

    private static void ValidatePrefix(string nickname)
    {
        ArgumentNullException.ThrowIfNull(nickname);
        if (nickname.Length == 0)
            throw new UsernameFormatException(UsernameError.NicknameCannotBeEmpty);
        if (char.IsAsciiDigit(nickname[0]))
            throw new UsernameFormatException(UsernameError.NicknameCannotStartWithDigit);
    }

    private static void ValidateCharacters(string nickname)
    {
        foreach (char character in nickname)
        {
            if (character != '_' && !char.IsAsciiLetterOrDigit(character))
                throw new UsernameFormatException(UsernameError.BadNicknameCharacter);
        }
    }

    private static ulong ParseDiscriminator(ReadOnlySpan<char> discriminator)
    {
        if (discriminator.IsEmpty)
            throw new UsernameFormatException(UsernameError.DiscriminatorCannotBeEmpty);

        ulong result = 0;
        foreach (char digit in discriminator)
        {
            if (!char.IsAsciiDigit(digit))
                throw new UsernameFormatException(UsernameError.BadDiscriminatorCharacter);
            uint value = (uint)(digit - '0');
            if (result > (ulong.MaxValue - value) / 10)
                throw new UsernameFormatException(UsernameError.DiscriminatorTooLarge);
            result = result * 10 + value;
        }
        if (result == 0)
            throw new UsernameFormatException(UsernameError.DiscriminatorCannotBeZero);
        if (discriminator.Length == 1)
            throw new UsernameFormatException(UsernameError.DiscriminatorCannotBeSingleDigit);
        if (discriminator.Length > 2 && discriminator[0] == '0')
            throw new UsernameFormatException(UsernameError.DiscriminatorCannotHaveLeadingZeros);
        return result;
    }

    internal static Scalar EncodeNickname(ReadOnlySpan<char> lowercase)
    {
        var thirtySeven = Scalar.FromUInt64(37);
        var result = Scalar.Zero;
        for (int i = lowercase.Length - 1; i > 0; i--)
            result = result * thirtySeven + Scalar.FromUInt64(CharacterValue(lowercase[i]));
        return result * Scalar.FromUInt64(27) + Scalar.FromUInt64(CharacterValue(lowercase[0]));
    }

    private static ulong CharacterValue(char character) => character switch
    {
        '_' => 1,
        >= 'a' and <= 'z' => (ulong)(character - 'a') + 2,
        _ => (ulong)(character - '0') + 28,
    };

    private static string Format(string nickname, ulong suffix) => string.Create(CultureInfo.InvariantCulture, $"{nickname}.{suffix:D2}");

    private static Statement MakeStatement()
    {
        var statement = new Statement();
        statement.Add("username_hash", ("username_sha_scalar", "G1"), ("nickname_scalar", "G2"), ("discriminator_scalar", "G3"));
        return statement;
    }

    private static Dictionary<string, RistrettoPoint> ProofPoints(RistrettoPoint lhs) => new()
    {
        ["G1"] = Generators[0], ["G2"] = Generators[1], ["G3"] = Generators[2], ["username_hash"] = lhs,
    };
}
