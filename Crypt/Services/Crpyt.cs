using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

public static class GenRsa
{
    public static void AesCB()
    {
        try
        {
            // Example 1: Basic encryption/decryption with random key
            Console.WriteLine("=== Example 1: Basic Encryption/Decryption ===");

            string originalText = "Hello, World! This is a secret message.";
            byte[] key = AesCbcEncryption.GenerateKey();
            byte[] iv = AesCbcEncryption.GenerateIV();

            Console.WriteLine($"Original: {originalText}");
            Console.WriteLine($"Key: {Convert.ToBase64String(key)}");
            Console.WriteLine($"Iv: {Convert.ToBase64String(iv)}");

            // Encrypt
            byte[] encrypted = AesCbcEncryption.Encrypt(originalText, key, iv);
            Console.WriteLine($"Encrypted (Base64): {Convert.ToBase64String(encrypted)}");

            // Decrypt
            string decrypted = AesCbcEncryption.Decrypt(encrypted, key, iv);
            Console.WriteLine($"Decrypted: {decrypted}");

            Console.WriteLine($"Match: {originalText == decrypted}");

            // Example 2: Convenient Base64 methods
            Console.WriteLine("\n=== Example 2: Convenient Base64 Methods ===");

            string encryptedBase64 = AesCbcEncryption.EncryptToBase64(originalText, key);
            Console.WriteLine($"Encrypted with IV (Base64): {encryptedBase64}");

            string decryptedFromBase64 = AesCbcEncryption.DecryptFromBase64(encryptedBase64, key);
            Console.WriteLine($"Decrypted: {decryptedFromBase64}");
            Console.WriteLine($"Match: {originalText == decryptedFromBase64}");

            // Example 3: Password-based encryption
            Console.WriteLine("\n=== Example 3: Password-based Encryption ===");

            string password = "MySecretPassword123!";
            byte[] salt = AesCbcEncryption.GenerateSalt();
            byte[] derivedKey = AesCbcEncryption.DeriveKeyFromPassword(password, salt);

            string passwordBasedEncrypted = AesCbcEncryption.EncryptToBase64(originalText, derivedKey);
            Console.WriteLine($"Password-based encrypted: {passwordBasedEncrypted}");

            // To decrypt, you need the same password and salt
            byte[] sameKey = AesCbcEncryption.DeriveKeyFromPassword(password, salt);
            string passwordBasedDecrypted = AesCbcEncryption.DecryptFromBase64(passwordBasedEncrypted, sameKey);
            Console.WriteLine($"Password-based decrypted: {passwordBasedDecrypted}");
            Console.WriteLine($"Match: {originalText == passwordBasedDecrypted}");

            // Display key information
            Console.WriteLine("\n=== Key Information ===");
            Console.WriteLine($"Key size: {key.Length} bytes ({key.Length * 8} bits)");
            Console.WriteLine($"IV size: {iv.Length} bytes ({iv.Length * 8} bits)");
            Console.WriteLine($"Salt size: {salt.Length} bytes");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error: {ex.Message}");
        }
    }


    public static string AesStart(string data, string keyStr, string ivStr)
    {
        // byte[] key = Encoding.UTF8.GetBytes("M9lwsWp1UxC7TaSjl68t0oMisFsgVKsRfqQd4VQH1vY=");
        // byte[] iv = Encoding.UTF8.GetBytes("9z2HAp7ic/jW9Ge1X5+GXg==");
        byte[] cipherBytes = Convert.FromBase64String(data);
        byte[] key = Convert.FromBase64String(keyStr);
        byte[] iv = Convert.FromBase64String(ivStr);

        string decrypted = AesCbcEncryption.Decrypt(cipherBytes, key, iv);

        return decrypted;
    }
    public static string Start(string data)
    {
        string publicKeyPem = File.ReadAllText("public.pem");
        string privateKeyPem = File.ReadAllText("private.pem");

        RsaHelper rsaHelper = new RsaHelper();
        // string encrypted = rsaHelper.EncryptRSA("Hello Secure World!", publicKeyPem);
        // Console.WriteLine("Encrypted: " + encrypted);

        string decrypted = rsaHelper.DecryptRSA(data, privateKeyPem);
        Console.WriteLine("Decrypted: " + decrypted);
        return decrypted;
    }

    public static void GeneratePEM()
    {
        // Generate RSA key pair
        var keyGen = new RsaKeyPairGenerator();
        keyGen.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
        AsymmetricCipherKeyPair keyPair = keyGen.GenerateKeyPair();

        // Save Private Key (PEM)
        using (TextWriter privateWriter = new StreamWriter("private.pem"))
        {
            var pemWriter = new PemWriter(privateWriter);
            pemWriter.WriteObject(keyPair.Private);
        }

        // Save Public Key (PEM)
        using (TextWriter publicWriter = new StreamWriter("public.pem"))
        {
            var pemWriter = new PemWriter(publicWriter);
            pemWriter.WriteObject(keyPair.Public);
        }

        Console.WriteLine("Keys generated and saved as PEM (public.pem, private.pem)");

    }
    public static AsymmetricKeyParameter LoadPublicKey(string path)
    {
        using var reader = File.OpenText(path);
        var pemReader = new PemReader(reader);
        return (AsymmetricKeyParameter)pemReader.ReadObject();
    }

    public static AsymmetricKeyParameter LoadPrivateKey(string path)
    {
        using var reader = File.OpenText(path);
        var pemReader = new PemReader(reader);
        return (AsymmetricKeyParameter)pemReader.ReadObject();
    }
}


public class RsaHelper
{
    public string EncryptRSA(string plaintext, string publicKeyPem)
    {
        byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext);

        // Load public key from PEM
        AsymmetricKeyParameter publicKey;
        using (var reader = new StringReader(publicKeyPem))
        {
            var pemReader = new PemReader(reader);
            publicKey = (AsymmetricKeyParameter)pemReader.ReadObject();
        }

        // Initialize engine with PKCS#1 padding
        IAsymmetricBlockCipher rsaEngine = new Pkcs1Encoding(new RsaEngine());
        rsaEngine.Init(true, publicKey); // true = encrypt

        // Encrypt
        byte[] encryptedData = rsaEngine.ProcessBlock(plaintextBytes, 0, plaintextBytes.Length);
        return Convert.ToBase64String(encryptedData);
    }

    public string DecryptRSA(string encryptedText, string privateKeyPem)
    {
        try
        {
            // Load private key from PEM
            AsymmetricKeyParameter privateKey;
            using (var reader = new StringReader(privateKeyPem))
            {
                var pemReader = new PemReader(reader);

                object keyObject = pemReader.ReadObject();
                if (keyObject is AsymmetricCipherKeyPair keyPair)
                {
                    // Extract the private part
                    privateKey = keyPair.Private;
                }
                else if (keyObject is AsymmetricKeyParameter keyParam)
                {
                    // Already a private key
                    privateKey = keyParam;
                }
                else
                {
                    throw new Exception("Unsupported key format in PEM.");
                }
                //privateKey = (AsymmetricKeyParameter)pemReader.ReadObject();
            }

            // Initialize engine with PKCS#1 padding
            IAsymmetricBlockCipher rsaEngine = new Pkcs1Encoding(new RsaEngine());
            rsaEngine.Init(false, privateKey); // false = decrypt

            string cleanInput = encryptedText.Trim()
                                 .Replace("\r", "")
                                 .Replace("\n", "")
                                 .Replace(" ", ""); // fix if + was turned into space

            // Decrypt
            byte[] encryptedData = Convert.FromBase64String(cleanInput);
            byte[] decryptedData = rsaEngine.ProcessBlock(encryptedData, 0, encryptedData.Length);

            return Encoding.UTF8.GetString(decryptedData);
        }
        catch (Exception ex)
        {
            throw new Exception("RSA Decryption failed", ex);
        }
    }

    
}

public static class Base64Validator
{
    public static bool IsValidBase64(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
            return false;

        // Base64 strings must be a multiple of 4 in length
        if (input.Length % 4 != 0)
            return false;

        // Regex to match valid Base64 characters
        var base64Regex = new Regex(@"^[a-zA-Z0-9\+/]*={0,2}$", RegexOptions.None);
        if (!base64Regex.IsMatch(input))
            return false;

        try
        {
            // Try to decode and re-encode to verify integrity
            var bytes = Convert.FromBase64String(input);
            var reEncoded = Convert.ToBase64String(bytes);
            return input.TrimEnd('=') == reEncoded.TrimEnd('=');
        }
        catch
        {
            return false;
        }
    }
}



