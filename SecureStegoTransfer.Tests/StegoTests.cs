using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using SecureStegoTransfer.Core.Stego;
using Xunit;

namespace SecureStegoTransfer.Tests;

public class StegoTests
{
    private static Image<Rgba32> MakeCover(int w = 400, int h = 300)
    {
        var img = new Image<Rgba32>(w, h);
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++)
                img[x, y] = new Rgba32((byte)(x % 256), (byte)(y % 256), (byte)((x + y) % 256), 255);
        return img;
    }

    [Fact]
    public void RoundTrip_EncodeDecode_ReturnsSameMessage()
    {
        using var cover = MakeCover();
        string msg = "Hello secure stego world. 12345.";
        string pwd = "StrongPassword!123";

        using var stego = SecureStegoService.Encode(cover, pwd, msg);
        string decoded = SecureStegoService.Decode(stego, pwd);

        Assert.Equal(msg, decoded);
    }

    [Fact]
    public void WrongPassword_Fails()
    {
        using var cover = MakeCover();
        string msg = "Secret message";
        string pwd = "CorrectPassword";
        string wrong = "WrongPassword";

        using var stego = SecureStegoService.Encode(cover, pwd, msg);

        Assert.ThrowsAny<Exception>(() => SecureStegoService.Decode(stego, wrong));
    }

    [Fact]
    public void TamperedImage_FailsIntegrity()
    {
        using var cover = MakeCover();
        string msg = "Tamper test message";
        string pwd = "CorrectPassword";

        using var stego = SecureStegoService.Encode(cover, pwd, msg);

        var p = stego[10, 10];
        p.R ^= 0x01;
        stego[10, 10] = p;

        Assert.ThrowsAny<Exception>(() => SecureStegoService.Decode(stego, pwd));
    }

    [Fact]
    public void InsufficientCapacity_Throws()
    {
        using var small = MakeCover(40, 40); 
        string huge = new string('A', 10000);
        string pwd = "CorrectPassword";

        Assert.ThrowsAny<Exception>(() => SecureStegoService.Encode(small, pwd, huge));
    }
}