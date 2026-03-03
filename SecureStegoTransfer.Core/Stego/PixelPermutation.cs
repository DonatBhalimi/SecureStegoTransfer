using System.Security.Cryptography;

namespace SecureStegoTransfer.Core.Stego;

public static class PixelPermutation
{
    public static int[] Generate(int width, int height, byte[] stegoKey, byte[] salt)
    {
        int n = checked(width * height);
        int[] idx = new int[n];
        for (int i = 0; i < n; i++) idx[i] = i;

        byte[] seedMaterial = new byte[stegoKey.Length + salt.Length];
        Buffer.BlockCopy(stegoKey, 0, seedMaterial, 0, stegoKey.Length);
        Buffer.BlockCopy(salt, 0, seedMaterial, stegoKey.Length, salt.Length);

        byte[] hash = SHA256.HashData(seedMaterial);
        int seed = BitConverter.ToInt32(hash, 0);

        var rng = new Random(seed);
        for (int i = n - 1; i > 0; i--)
        {
            int j = rng.Next(i + 1);
            (idx[i], idx[j]) = (idx[j], idx[i]);
        }

        return idx;
    }
}