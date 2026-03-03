using System.Security.Cryptography;

namespace SecureStegoTransfer.Core.Crypto;

public static class AesEncryptor
{
    public static (byte[] Nonce, byte[] Ciphertext, byte[] Tag) Encrypt(byte[] plaintext, byte[] encKey, byte[] nonce)
    {
        if (encKey.Length != 32) throw new ArgumentException("encKey must be 32 bytes (AES-256).");
        if (nonce.Length != Constants.NonceLen) throw new ArgumentException($"nonce must be {Constants.NonceLen} bytes.");

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[Constants.TagLen];

        using var gcm = new AesGcm(encKey, Constants.TagLen);
        gcm.Encrypt(nonce, plaintext, ciphertext, tag);

        return (nonce, ciphertext, tag);
    }

    public static byte[] Decrypt(byte[] ciphertext, byte[] encKey, byte[] nonce, byte[] tag)
    {
        if (encKey.Length != 32) throw new ArgumentException("encKey must be 32 bytes (AES-256).");
        if (nonce.Length != Constants.NonceLen) throw new ArgumentException($"nonce must be {Constants.NonceLen} bytes.");
        if (tag.Length != Constants.TagLen) throw new ArgumentException($"tag must be {Constants.TagLen} bytes.");

        byte[] plaintext = new byte[ciphertext.Length];

        using var gcm = new AesGcm(encKey, Constants.TagLen);
        gcm.Decrypt(nonce, ciphertext, tag, plaintext);

        return plaintext;
    }
}