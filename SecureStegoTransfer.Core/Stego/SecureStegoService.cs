using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SecureStegoTransfer.Core.Serialization;

namespace SecureStegoTransfer.Core.Stego;

public static class SecureStegoService
{
    public static Image<Rgba32> Encode(Image<Rgba32> coverPng, string password, string message)
    {
        byte[] payload = PackageSerializer.BuildPayload(password, message);
        
        return LsbSteganography.Embed(coverPng, payload, password);
    }

    public static string Decode(Image<Rgba32> stegoPng, string password)
    {
        byte[] payload = LsbSteganography.Extract(stegoPng, password);
        return PackageSerializer.ParseAndDecrypt(password, payload);
    }
}