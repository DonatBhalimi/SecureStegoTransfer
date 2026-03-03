using System.Security.Cryptography;

namespace SecureStegoTransfer.Core.Crypto;

public static class HmacService
{
    public static byte[] Compute(byte[] macKey, ReadOnlySpan<byte> data)
    {
        using var h = new HMACSHA256(macKey);
        return h.ComputeHash(data.ToArray());
    }
}