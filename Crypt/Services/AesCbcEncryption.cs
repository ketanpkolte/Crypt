using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public class AesCbcEncryption
{
    // AES 256 requires a 32-byte key (256 bits)
    private const int KeySize = 32;
    // AES uses 16-byte blocks, so IV is 16 bytes
    private const int IvSize = 16;

    /// <summary>
    /// Generates a cryptographically secure random key
    /// </summary>
    public static byte[] GenerateKey()
    {
        using (var rng = RandomNumberGenerator.Create())
        {
            byte[] key = new byte[KeySize];
            rng.GetBytes(key);
            return key;
        }
    }

    /// <summary>
    /// Generates a cryptographically secure random IV
    /// </summary>
    public static byte[] GenerateIV()
    {
        using (var rng = RandomNumberGenerator.Create())
        {
            byte[] iv = new byte[IvSize];
            rng.GetBytes(iv);
            return iv;
        }
    }

    /// <summary>
    /// Encrypts plaintext using AES 256-CBC
    /// </summary>
    /// <param name="plainText">Text to encrypt</param>
    /// <param name="key">32-byte encryption key</param>
    /// <param name="iv">16-byte initialization vector</param>
    /// <returns>Encrypted bytes</returns>
    public static byte[] Encrypt(string plainText, byte[] key, byte[] iv)
    {
        if (string.IsNullOrEmpty(plainText))
            throw new ArgumentException("Plain text cannot be null or empty");
        if (key == null || key.Length != KeySize)
            throw new ArgumentException($"Key must be {KeySize} bytes");
        if (iv == null || iv.Length != IvSize)
            throw new ArgumentException($"IV must be {IvSize} bytes");

        byte[] encrypted;

        using (Aes aesAlg = Aes.Create())
        {
            aesAlg.Key = key;
            aesAlg.IV = iv;
            aesAlg.Mode = CipherMode.CBC;
            aesAlg.Padding = PaddingMode.PKCS7;

            ICryptoTransform encryptor = aesAlg.CreateEncryptor(aesAlg.Key, aesAlg.IV);

            using (MemoryStream msEncrypt = new MemoryStream())
            {
                using (CryptoStream csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write))
                {
                    using (StreamWriter swEncrypt = new StreamWriter(csEncrypt))
                    {
                        swEncrypt.Write(plainText);
                    }
                    encrypted = msEncrypt.ToArray();
                }
            }
        }

        return encrypted;
    }

    /// <summary>
    /// Decrypts ciphertext using AES 256-CBC
    /// </summary>
    /// <param name="cipherText">Encrypted bytes</param>
    /// <param name="key">32-byte encryption key</param>
    /// <param name="iv">16-byte initialization vector</param>
    /// <returns>Decrypted plaintext</returns>
    public static string Decrypt(byte[] cipherText, byte[] key, byte[] iv)
    {
        if (cipherText == null || cipherText.Length <= 0)
            throw new ArgumentException("Cipher text cannot be null or empty");
        if (key == null || key.Length != KeySize)
            throw new ArgumentException($"Key must be {KeySize} bytes");
        if (iv == null || iv.Length != IvSize)
            throw new ArgumentException($"IV must be {IvSize} bytes");

        string plaintext = null;

        using (Aes aesAlg = Aes.Create())
        {
            aesAlg.Key = key;
            aesAlg.IV = iv;
            aesAlg.Mode = CipherMode.CBC;
            aesAlg.Padding = PaddingMode.PKCS7;

            ICryptoTransform decryptor = aesAlg.CreateDecryptor(aesAlg.Key, aesAlg.IV);

            using (MemoryStream msDecrypt = new MemoryStream(cipherText))
            {
                using (CryptoStream csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read))
                {
                    using (StreamReader srDecrypt = new StreamReader(csDecrypt))
                    {
                        plaintext = srDecrypt.ReadToEnd();
                    }
                }
            }
        }

        return plaintext;
    }

    /// <summary>
    /// Convenience method that encrypts and returns Base64-encoded result with IV prepended
    /// </summary>
    /// <param name="plainText">Text to encrypt</param>
    /// <param name="key">32-byte encryption key</param>
    /// <returns>Base64-encoded encrypted data with IV prepended</returns>
    public static string EncryptToBase64(string plainText, byte[] key)
    {
        byte[] iv = GenerateIV();
        byte[] encrypted = Encrypt(plainText, key, iv);
        
        // Prepend IV to encrypted data
        byte[] result = new byte[iv.Length + encrypted.Length];
        Buffer.BlockCopy(iv, 0, result, 0, iv.Length);
        Buffer.BlockCopy(encrypted, 0, result, iv.Length, encrypted.Length);
        
        return Convert.ToBase64String(result);
    }

    /// <summary>
    /// Convenience method that decrypts Base64-encoded data with IV prepended
    /// </summary>
    /// <param name="cipherTextBase64">Base64-encoded encrypted data with IV prepended</param>
    /// <param name="key">32-byte encryption key</param>
    /// <returns>Decrypted plaintext</returns>
    public static string DecryptFromBase64(string cipherTextBase64, byte[] key)
    {
        byte[] fullCipher = Convert.FromBase64String(cipherTextBase64);
        
        // Extract IV from the beginning
        byte[] iv = new byte[IvSize];
        Buffer.BlockCopy(fullCipher, 0, iv, 0, iv.Length);
        
        // Extract encrypted data
        byte[] encrypted = new byte[fullCipher.Length - IvSize];
        Buffer.BlockCopy(fullCipher, IvSize, encrypted, 0, encrypted.Length);
        
        return Decrypt(encrypted, key, iv);
    }

    /// <summary>
    /// Derives a key from a password using PBKDF2
    /// </summary>
    /// <param name="password">Password to derive key from</param>
    /// <param name="salt">Salt for key derivation</param>
    /// <param name="iterations">Number of iterations (recommended: 100000+)</param>
    /// <returns>32-byte derived key</returns>
    public static byte[] DeriveKeyFromPassword(string password, byte[] salt, int iterations = 100000)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Password cannot be null or empty");
        if (salt == null || salt.Length < 16)
            throw new ArgumentException("Salt must be at least 16 bytes");

        using (var pbkdf2 = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256))
        {
            return pbkdf2.GetBytes(KeySize);
        }
    }

    /// <summary>
    /// Generates a cryptographically secure salt for key derivation
    /// </summary>
    /// <param name="size">Salt size in bytes (recommended: 16+)</param>
    /// <returns>Random salt</returns>
    public static byte[] GenerateSalt(int size = 16)
    {
        using (var rng = RandomNumberGenerator.Create())
        {
            byte[] salt = new byte[size];
            rng.GetBytes(salt);
            return salt;
        }
    }
}
