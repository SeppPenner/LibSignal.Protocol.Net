// SPDX-License-Identifier: AGPL-3.0-only
// Port of the gzip reader contract in rust/message-backup/src/frame.rs (libsignal v0.110.0).

#nullable enable

using System;
using System.Buffers.Binary;
using System.IO;
using Org.BouncyCastle.Utilities.Zlib;

namespace LibSignal.MessageBackup;

internal sealed class SingleGzipMemberStream : Stream
{
    private static readonly uint[] CrcTable = CreateCrcTable();
    private readonly Stream input;
    private readonly IDisposable? decryption;
    private readonly ZStream inflater = new();
    private readonly byte[] compressed = new byte[32 * 1024];
    private readonly byte[] uncompressed = new byte[32 * 1024];
    private uint crc = uint.MaxValue;
    private uint size;
    private bool started;
    private bool finished;
    private bool disposed;

    internal SingleGzipMemberStream(Stream input, IDisposable? decryption = null)
    {
        this.input = input;
        this.decryption = decryption;
        inflater.inflateInit(true);
        inflater.next_in = compressed;
        inflater.next_out = uncompressed;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (finished || buffer.IsEmpty)
            return 0;
        if (!started)
        {
            ReadHeader();
            started = true;
        }

        inflater.next_out_index = 0;
        inflater.avail_out = Math.Min(buffer.Length, uncompressed.Length);
        do
        {
            if (inflater.avail_in == 0)
            {
                inflater.next_in_index = 0;
                inflater.avail_in = input.Read(compressed);
            }

            int result = inflater.inflate(JZlib.Z_NO_FLUSH);
            if (result == JZlib.Z_BUF_ERROR && inflater.avail_in == 0)
                throw new EndOfStreamException("unexpected end of file");
            if (result != JZlib.Z_OK && result != JZlib.Z_STREAM_END)
                throw new InvalidDataException(inflater.msg ?? "invalid gzip member");

            int count = inflater.next_out_index;
            var data = uncompressed.AsSpan(0, count);
            crc = UpdateCrc(crc, data);
            size = unchecked(size + (uint)count);
            if (result == JZlib.Z_STREAM_END)
            {
                ReadFooter();
                finished = true;
            }
            if (count != 0 || finished)
            {
                data.CopyTo(buffer);
                return count;
            }
        } while (true);
    }

    private void ReadHeader()
    {
        Span<byte> header = stackalloc byte[10];
        input.ReadExactly(header);
        byte flags = header[3];
        if (header[0] != 0x1f || header[1] != 0x8b || header[2] != 8 || (flags & 0xe0) != 0)
            throw new InvalidDataException("invalid gzip header");

        uint checksum = UpdateCrc(uint.MaxValue, header);
        if ((flags & 4) != 0)
        {
            input.ReadExactly(header[..2]);
            int length = BinaryPrimitives.ReadUInt16LittleEndian(header);
            checksum = UpdateCrc(checksum, header[..2]);
            while (length > 0)
            {
                int count = Math.Min(compressed.Length, length);
                input.ReadExactly(compressed.AsSpan(0, count));
                checksum = UpdateCrc(checksum, compressed.AsSpan(0, count));
                length -= count;
            }
        }
        if ((flags & 8) != 0)
            checksum = SkipHeaderString(checksum);
        if ((flags & 16) != 0)
            checksum = SkipHeaderString(checksum);
        if ((flags & 2) != 0)
        {
            input.ReadExactly(header[..2]);
            if (BinaryPrimitives.ReadUInt16LittleEndian(header) != (ushort)~checksum)
                throw new InvalidDataException("invalid gzip header checksum");
        }
    }

    private uint SkipHeaderString(uint checksum)
    {
        int next;
        do
        {
            next = input.ReadByte();
            if (next < 0)
                throw new EndOfStreamException("unexpected end of file");
            checksum = CrcTable[(checksum ^ (byte)next) & 0xff] ^ (checksum >> 8);
        } while (next != 0);
        return checksum;
    }

    private void ReadFooter()
    {
        Span<byte> footer = stackalloc byte[8];
        int buffered = Math.Min(footer.Length, inflater.avail_in);
        compressed.AsSpan(inflater.next_in_index, buffered).CopyTo(footer);
        input.ReadExactly(footer[buffered..]);
        if (BinaryPrimitives.ReadUInt32LittleEndian(footer) != ~crc ||
            BinaryPrimitives.ReadUInt32LittleEndian(footer[4..]) != size)
            throw new InvalidDataException("invalid gzip footer");
    }

    private static uint UpdateCrc(uint value, ReadOnlySpan<byte> bytes)
    {
        foreach (byte item in bytes)
            value = CrcTable[(value ^ item) & 0xff] ^ (value >> 8);
        return value;
    }

    private static uint[] CreateCrcTable()
    {
        var table = new uint[256];
        for (uint index = 0; index < table.Length; index++)
        {
            uint value = index;
            for (int bit = 0; bit < 8; bit++)
                value = (value >> 1) ^ ((value & 1) == 0 ? 0u : 0xedb88320u);
            table[index] = value;
        }
        return table;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !disposed)
        {
            disposed = true;
            inflater.inflateEnd();
            try
            {
                input.Dispose();
            }
            finally
            {
                decryption?.Dispose();
            }
        }
        base.Dispose(disposing);
    }

    public override bool CanRead => !disposed;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
