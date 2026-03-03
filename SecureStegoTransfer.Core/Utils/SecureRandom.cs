using System.Security.Cryptography;

namespace SecureStegoTransfer.Core.Utils;

public static class SecureRandom
{
    public static byte[] Bytes(int len)
    {
        byte[] b = new byte[len];
        RandomNumberGenerator.Fill(b);
        return b;
    }
}