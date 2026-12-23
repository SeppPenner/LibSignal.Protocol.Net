// SPDX-License-Identifier: AGPL-3.0-only
// Port of rust/message-backup/src/args.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Text;
using LibSignal.Core;

namespace LibSignal.MessageBackup;

/// <summary>Parses textual arguments for backup tools.</summary>
public static class BackupArguments
{
    /// <summary>Parses a fixed number of bytes from hexadecimal digits.</summary>
    public static byte[] ParseHexBytes(string input, int byteCount)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentOutOfRangeException.ThrowIfNegative(byteCount);
        int digits = Encoding.UTF8.GetByteCount(input);
        if (digits != 2L * byteCount)
            throw new FormatException($"got {digits} hex digits, expected {2L * byteCount} ({byteCount} bytes)");
        for (int index = 0; index < input.Length; index++)
        {
            char character = input[index];
            if (!char.IsAsciiHexDigit(character))
                throw new FormatException($"character {character} at position {index} is not a hex digit");
        }
        return Convert.FromHexString(input);
    }

    /// <summary>Parses an ACI from its service ID string.</summary>
    public static Aci ParseAci(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        return Aci.Parse(input) ?? throw new FormatException(
            "invalid ACI, expected a UUID like \"55555555-5555-5555-5555-555555555555\"");
    }
}
