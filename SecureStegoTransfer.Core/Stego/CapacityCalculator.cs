namespace SecureStegoTransfer.Core.Stego;

public static class CapacityCalculator
{
    public static int GetCapacityBytes(int width, int height)
    {
        long capacityBits = (long)width * height * 3;
        return (int)(capacityBits / 8);
    }

    public static void EnsureCapacityOrThrow(int width, int height, int payloadBytes)
    {
        int cap = GetCapacityBytes(width, height);
        if (payloadBytes > cap)
            throw new InvalidOperationException($"Image too small. Capacity={cap} bytes, required={payloadBytes} bytes.");
    }
}