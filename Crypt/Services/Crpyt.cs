using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

public static class GenRsa
{
    public static string pqr(string data)
    {
        string publicKeyPem = File.ReadAllText("public.pem");
        string privateKeyPem = File.ReadAllText("private.pem");

        var rsaHelper = new RsaHelper();
        // string encrypted = rsaHelper.EncryptRSA("Hello Secure World!", publicKeyPem);
        // Console.WriteLine("Encrypted: " + encrypted);

        string decrypted = rsaHelper.DecryptRSA(data, privateKeyPem);
        Console.WriteLine("Decrypted: " + decrypted);
        return decrypted;
    }

    public static void xyz()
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