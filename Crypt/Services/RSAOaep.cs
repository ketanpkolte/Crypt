using System;
using System.Security.Cryptography;
using System.Text;

public class RSAOaep
{
    // Encrypt plaintext using RSA-OAEP (SHA-256)
    public static string EncryptRSA(string plaintext, string publicKeyPem)
    {
        byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext);

        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(publicKeyPem);
        byte[] encryptedBytes = rsa.Encrypt(plaintextBytes, RSAEncryptionPadding.OaepSHA256);
        return Convert.ToBase64String(encryptedBytes);
    }

    // Decrypt ciphertext using RSA-OAEP (SHA-256)
    public static string DecryptRSA(string base64Ciphertext, string privateKeyPem)
    {
        byte[] cipherBytes = Convert.FromBase64String(base64Ciphertext);

        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(privateKeyPem);

        byte[] decryptedBytes = rsa.Decrypt(cipherBytes, RSAEncryptionPadding.OaepSHA256);
        return Encoding.UTF8.GetString(decryptedBytes);
    }
}
