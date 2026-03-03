namespace SecureStegoTransfer.Core;

public static class Constants
{
    public static readonly byte[] Magic = new byte[] { (byte)'S', (byte)'T', (byte)'G', (byte)'1' };
    public const byte Version = 0x01;

    public const int SaltLen = 16;
    public const int NonceLen = 12;     
    public const int TagLen = 16;       
    public const int HmacLen = 32;      

    public const int HeaderFixedLen = 16;

    public const byte Flag_AesGcm = 0b0000_0001; 
}