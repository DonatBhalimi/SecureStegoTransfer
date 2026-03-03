using System.Text;
using SecureStegoTransfer.Core.Crypto;
using SecureStegoTransfer.Core.Utils;

namespace SecureStegoTransfer.Core.Serialization;

public static class PackageSerializer
{
    public static byte[] BuildPayload(string password, string message)
    {
        byte[] plaintext = Encoding.UTF8.GetBytes(message);

        byte[] salt = Utils.SecureRandom.Bytes(Constants.SaltLen);
        byte[] nonce = Utils.SecureRandom.Bytes(Constants.NonceLen);

        var keys = KeyDerivation.Derive(password, salt);

        var (Nonce, Ciphertext, Tag) = AesEncryptor.Encrypt(plaintext, keys.EncKey, nonce);

        byte flags = Constants.Flag_AesGcm;

        byte[] header = new byte[Constants.HeaderFixedLen];
        
        Constants.Magic.CopyTo(header, 0);
        header[4] = Constants.Version;
        header[5] = flags;
        header[6] = Constants.SaltLen;
        header[7] = Constants.NonceLen;

        Endian.WriteUInt32LE(header.AsSpan(8, 4), (uint)Ciphertext.Length);

        header[12] = Constants.TagLen;
        header[13] = Constants.HmacLen;
        header[14] = 0;
        header[15] = 0;

        int totalLen = Constants.HeaderFixedLen + Constants.SaltLen+ Constants.NonceLen + Ciphertext.Length + Constants.TagLen + Constants.HmacLen;

        byte[] payload = new byte[totalLen];
        int offset = 0;

        Buffer.BlockCopy(header, 0, payload, offset, header.Length);
        offset += header.Length;

        Buffer.BlockCopy(salt, 0, payload, offset, salt.Length);
        offset += salt.Length;

        Buffer.BlockCopy(Nonce, 0, payload, offset, Nonce.Length);
        offset += Nonce.Length;

        Buffer.BlockCopy(Ciphertext, 0, payload, offset, Ciphertext.Length);
        offset += Ciphertext.Length;

        Buffer.BlockCopy(Tag, 0, payload, offset, Tag.Length);
        offset += Tag.Length;

        byte[] hmac = HmacService.Compute(keys.MacKey, payload.AsSpan(0, offset));
        if (hmac.Length != Constants.HmacLen) throw new InvalidOperationException("HMAC length mismatch.");

        Buffer.BlockCopy(hmac, 0, payload, offset, hmac.Length);

        return payload;
    }

    public static string ParseAndDecrypt(string password, byte[] payload)
    {
        if (payload.Length < Constants.HeaderFixedLen + Constants.SaltLen + Constants.NonceLen + Constants.TagLen + Constants.HmacLen)
            throw new InvalidOperationException("Payload too small.");

        ReadOnlySpan<byte> span = payload;

        if (!span.Slice(0, 4).SequenceEqual(Constants.Magic))
            throw new InvalidOperationException("Invalid magic bytes (not a STG1 payload).");

        byte version = span[4];
        if (version != Constants.Version)
            throw new InvalidOperationException($"Unsupported version: {version}");

        byte flags = span[5];
        bool isGcm = (flags & Constants.Flag_AesGcm) != 0;
        if (!isGcm) throw new InvalidOperationException("Only AES-GCM is supported in this implementation.");

        byte saltLen = span[6];
        byte nonceLen = span[7];

        if (saltLen != Constants.SaltLen) throw new InvalidOperationException("Salt length mismatch.");
        if (nonceLen != Constants.NonceLen) throw new InvalidOperationException("Nonce length mismatch.");

        uint cipherLen = Endian.ReadUInt32LE(span.Slice(8, 4));
        byte tagLen = span[12];
        byte hmacLen = span[13];

        if (tagLen != Constants.TagLen) throw new InvalidOperationException("Tag length mismatch.");
        if (hmacLen != Constants.HmacLen) throw new InvalidOperationException("HMAC length mismatch.");

        int expectedTotal =Constants.HeaderFixedLen +Constants.SaltLen + Constants.NonceLen +checked((int)cipherLen) + Constants.TagLen + Constants.HmacLen;

        if (payload.Length != expectedTotal)
            throw new InvalidOperationException("Payload length does not match header.");

        int offset = Constants.HeaderFixedLen;

        byte[] salt = span.Slice(offset, Constants.SaltLen).ToArray();
        offset += Constants.SaltLen;

        byte[] nonce = span.Slice(offset, Constants.NonceLen).ToArray();
        offset += Constants.NonceLen;

        byte[] ciphertext = span.Slice(offset, (int)cipherLen).ToArray();
        offset += (int)cipherLen;

        byte[] tag = span.Slice(offset, Constants.TagLen).ToArray();
        offset += Constants.TagLen;

        byte[] providedHmac = span.Slice(offset, Constants.HmacLen).ToArray();

        var keys = KeyDerivation.Derive(password, salt);

        byte[] computedHmac = HmacService.Compute(keys.MacKey, span.Slice(0, offset));
        if (!ByteHelpers.ConstantTimeEquals(computedHmac, providedHmac))
            throw new InvalidOperationException("Integrity check failed (wrong password or image was modified).");

        byte[] plaintext = AesEncryptor.Decrypt(ciphertext, keys.EncKey, nonce, tag);
        return Encoding.UTF8.GetString(plaintext);
    }

    public static int GetPayloadTotalLengthFromHeader(ReadOnlySpan<byte> headerFixed, ReadOnlySpan<byte> salt)
    {
        if (headerFixed.Length != Constants.HeaderFixedLen) throw new ArgumentException("headerFixed must be 16 bytes.");
        if (!headerFixed.Slice(0, 4).SequenceEqual(Constants.Magic)) throw new InvalidOperationException("Invalid magic in header.");

        uint cipherLen = Endian.ReadUInt32LE(headerFixed.Slice(8, 4));

        return Constants.HeaderFixedLen + Constants.SaltLen + Constants.NonceLen+ checked((int)cipherLen)+ Constants.TagLen+ Constants.HmacLen;
    }
}