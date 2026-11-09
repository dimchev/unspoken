using System.Security.Cryptography;

namespace Unspoken.Core;

public sealed record Sealed(byte[] Nonce, byte[] Ciphertext, byte[] Tag);

/// <summary>AES-256-GCM + PBKDF2-SHA256. Uses only the .NET runtime's built-in cryptography.</summary>
internal static class VaultCrypto
{
    public const int KeySize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int SaltSize = 16;

    /// <summary>OWASP 2023 recommendation for PBKDF2-HMAC-SHA256.</summary>
    public const int DefaultIterations = 600_000;

    public static byte[] DeriveKek(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt, int iterations)
    {
        if (iterations < 1000)
        {
            throw new UnspokenException("Vault file has an unsafe KDF iteration count.");
        }

        return Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, KeySize);
    }

    public static Sealed Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        EnsureSupported();
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return new Sealed(nonce, ciphertext, tag);
    }

    /// <exception cref="CryptographicException">Wrong key or tampered data.</exception>
    public static byte[] Open(ReadOnlySpan<byte> key, Sealed data, ReadOnlySpan<byte> associatedData)
    {
        EnsureSupported();
        if (data.Nonce.Length != NonceSize || data.Tag.Length != TagSize)
        {
            throw new CryptographicException("Malformed sealed data.");
        }

        var plaintext = new byte[data.Ciphertext.Length];
        using var aes = new AesGcm(key, TagSize);
        try
        {
            aes.Decrypt(data.Nonce, data.Ciphertext, data.Tag, plaintext, associatedData);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }

        return plaintext;
    }

    private static void EnsureSupported()
    {
        if (!AesGcm.IsSupported)
        {
            throw new UnspokenException("AES-GCM is not available on this system (on Linux, install OpenSSL 1.1+).");
        }
    }
}
