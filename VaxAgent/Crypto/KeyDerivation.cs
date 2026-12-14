using System.Security.Cryptography;

namespace VaxDrive.VaxAgent.Crypto;

public static class KeyDerivation
{
    public static byte[] DeriveAesKey(byte[] hardwareToken)
    {
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, hardwareToken, 32, System.Text.Encoding.UTF8.GetBytes("VAXDRIVE-V1"));
    }
    // Derives a 32-byte AES-256-GCM key from the hardware token using HKDF-SHA256.
    // Returns a 32-byte array.

    public static byte[] DeriveHmacKey(byte[] hardwareToken)
    {
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, hardwareToken, 32, System.Text.Encoding.UTF8.GetBytes("VAXDRIVE-HMAC-V1"));
    }
    // Derives a 32-byte HMAC-SHA256 key from the hardware token using HKDF-SHA256.
    // Returns a 32-byte array.
}
