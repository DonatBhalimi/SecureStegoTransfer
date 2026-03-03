using System.Security.Cryptography;

namespace SecureStegoTransfer.Core.Utils;

public static class ByteHelpers
{
    public static bool ConstantTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        return CryptographicOperations.FixedTimeEquals(a, b);
    }
}