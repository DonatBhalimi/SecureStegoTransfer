using System.Security.Cryptography;
using System.Text;

namespace SecureStegoTransfer.Core.Crypto;

public sealed class DerivedKeys
{
    public required byte[] EncKey { get; init; }   
    public required byte[] MacKey { get; init; }   
    public required byte[] StegoKey { get; init; } 
}

public static class KeyDerivation
{
    private const int Iterations = 310_000;

    public static DerivedKeys Derive(string password, byte[] salt)
    {
        if (salt.Length != Constants.SaltLen)
            throw new ArgumentException($"Salt must be {Constants.SaltLen} bytes.");

        using var pbkdf2 = new Rfc2898DeriveBytes(
            password: password,
            salt: salt,
            iterations: Iterations,
            hashAlgorithm: HashAlgorithmName.SHA256
        );

        byte[] all = pbkdf2.GetBytes(96);

        return new DerivedKeys
        {
            EncKey = all[..32],
            MacKey = all[32..64],
            StegoKey = all[64..96]
        };
    }
}