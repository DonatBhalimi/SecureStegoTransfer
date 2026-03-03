using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SecureStegoTransfer.Core.Crypto;
using SecureStegoTransfer.Core.Serialization;

namespace SecureStegoTransfer.Core.Stego;

public static class LsbSteganography
{
    public static Image<Rgba32> Embed(Image<Rgba32> cover, byte[] payload, string password)
    {
        int preLenBytes = Constants.HeaderFixedLen + Constants.SaltLen;
        if (payload.Length < preLenBytes)
            throw new ArgumentException("Invalid payload.");

        CapacityCalculator.EnsureCapacityOrThrow(cover.Width, cover.Height, payload.Length);

        var img = cover.Clone();

        byte[] preamble = payload.Take(preLenBytes).ToArray();
        WriteSequential(img, preamble);

        byte[] salt = payload.Skip(Constants.HeaderFixedLen).Take(Constants.SaltLen).ToArray();
        var keys = KeyDerivation.Derive(password, salt);
        int[] perm = PixelPermutation.Generate(img.Width, img.Height, keys.StegoKey, salt);

        byte[] remaining = payload.Skip(preLenBytes).ToArray();
        int bitsAlreadyUsed = preLenBytes * 8;

        WriteWithPermutation(img, remaining, perm, bitsAlreadyUsed);

        return img;
    }

    public static byte[] Extract(Image<Rgba32> stego, string password)
    {
        int preLenBytes = Constants.HeaderFixedLen + Constants.SaltLen;
        byte[] preamble = ExtractSequential(stego, preLenBytes);

        ReadOnlySpan<byte> header = preamble.AsSpan(0, Constants.HeaderFixedLen);
        ReadOnlySpan<byte> salt = preamble.AsSpan(Constants.HeaderFixedLen, Constants.SaltLen);

        if (!header.Slice(0, 4).SequenceEqual(Constants.Magic))
            throw new InvalidOperationException("No hidden STG1 payload found (magic mismatch).");

        int totalLen = PackageSerializer.GetPayloadTotalLengthFromHeader(header, salt);

        CapacityCalculator.EnsureCapacityOrThrow(stego.Width, stego.Height, totalLen);

        var keys = KeyDerivation.Derive(password, salt.ToArray());
        int[] perm = PixelPermutation.Generate(stego.Width, stego.Height, keys.StegoKey, salt.ToArray());

        byte[] fullPayload = new byte[totalLen];

        Buffer.BlockCopy(preamble, 0, fullPayload, 0, preLenBytes);

        int remainingBytes = totalLen - preLenBytes;
        byte[] remaining = ExtractWithPermutation(stego, remainingBytes, perm, preLenBytes * 8);

        Buffer.BlockCopy(remaining, 0, fullPayload, preLenBytes, remainingBytes);

        return fullPayload;
    }

    private static void WriteSequential(Image<Rgba32> img, byte[] data)
    {
        int totalBits = data.Length * 8;
        int bitIndex = 0;

        for (int y = 0; y < img.Height && bitIndex < totalBits; y++)
        {
            for (int x = 0; x < img.Width && bitIndex < totalBits; x++)
            {
                var c = img[x, y];

                if (bitIndex < totalBits) c.R = SetLsb(c.R, GetBit(data, bitIndex++));
                if (bitIndex < totalBits) c.G = SetLsb(c.G, GetBit(data, bitIndex++));
                if (bitIndex < totalBits) c.B = SetLsb(c.B, GetBit(data, bitIndex++));

                img[x, y] = c;
            }
        }
    }

    private static void WriteWithPermutation(Image<Rgba32> img, byte[] data, int[] perm, int skipBits)
    {
        int totalBits = data.Length * 8;
        int bitIndex = 0;

        int skipped = 0;
        int permIndex = 0;

        while (permIndex < perm.Length && skipped < skipBits)
        {
            skipped += 3;
            permIndex++;
        }

        for (int p = permIndex; p < perm.Length && bitIndex < totalBits; p++)
        {
            int pix = perm[p];
            int x = pix % img.Width;
            int y = pix / img.Width;

            var c = img[x, y];

            if (bitIndex < totalBits) c.R = SetLsb(c.R, GetBit(data, bitIndex++));
            if (bitIndex < totalBits) c.G = SetLsb(c.G, GetBit(data, bitIndex++));
            if (bitIndex < totalBits) c.B = SetLsb(c.B, GetBit(data, bitIndex++));

            img[x, y] = c;
        }

        if (bitIndex != totalBits)
            throw new InvalidOperationException("Failed to embed full payload.");
    }

    private static byte[] ExtractSequential(Image<Rgba32> img, int byteCount)
    {
        int totalBits = byteCount * 8;
        byte[] data = new byte[byteCount];

        int bitIndex = 0;

        for (int y = 0; y < img.Height && bitIndex < totalBits; y++)
        {
            for (int x = 0; x < img.Width && bitIndex < totalBits; x++)
            {
                var c = img[x, y];

                if (bitIndex < totalBits) SetBit(data, bitIndex++, (byte)(c.R & 1));
                if (bitIndex < totalBits) SetBit(data, bitIndex++, (byte)(c.G & 1));
                if (bitIndex < totalBits) SetBit(data, bitIndex++, (byte)(c.B & 1));
            }
        }

        return data;
    }

    private static byte[] ExtractWithPermutation(Image<Rgba32> img, int byteCount, int[] perm, int skipBits)
    {
        int totalBits = byteCount * 8;
        byte[] data = new byte[byteCount];

        int bitIndex = 0;

        int skipped = 0;
        int permIndex = 0;

        while (permIndex < perm.Length && skipped < skipBits)
        {
            skipped += 3;
            permIndex++;
        }

        for (int p = permIndex; p < perm.Length && bitIndex < totalBits; p++)
        {
            int pix = perm[p];
            int x = pix % img.Width;
            int y = pix / img.Width;

            var c = img[x, y];

            if (bitIndex < totalBits) SetBit(data, bitIndex++, (byte)(c.R & 1));
            if (bitIndex < totalBits) SetBit(data, bitIndex++, (byte)(c.G & 1));
            if (bitIndex < totalBits) SetBit(data, bitIndex++, (byte)(c.B & 1));
        }

        if (bitIndex != totalBits)
            throw new InvalidOperationException("Failed to extract full payload.");

        return data;
    }

    private static byte GetBit(byte[] bytes, int bitIndex)
    {
        int byteIndex = bitIndex / 8;
        int bitInByte = 7 - (bitIndex % 8);
        return (byte)((bytes[byteIndex] >> bitInByte) & 1);
    }

    private static void SetBit(byte[] bytes, int bitIndex, byte bit)
    {
        int byteIndex = bitIndex / 8;
        int bitInByte = 7 - (bitIndex % 8);
        byte mask = (byte)(1 << bitInByte);

        if (bit == 1)
            bytes[byteIndex] |= mask;
        else
            bytes[byteIndex] &= (byte)~mask;
    }

    private static byte SetLsb(byte value, byte bit)
    {
        return (byte)((value & 0xFE) | (bit & 1));
    }
}