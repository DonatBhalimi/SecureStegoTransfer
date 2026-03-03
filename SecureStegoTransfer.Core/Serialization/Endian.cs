using System.Buffers.Binary;

namespace SecureStegoTransfer.Core.Serialization;

public static class Endian
{
    public static void WriteUInt32LE(Span<byte> dest, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(dest, value);

    public static uint ReadUInt32LE(ReadOnlySpan<byte> src) =>
        BinaryPrimitives.ReadUInt32LittleEndian(src);
}