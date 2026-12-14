using System.IO;

namespace VaxDrive.VaxAgent.Crypto;

public static class HardwareTokenProvider
{
    public static byte[] GetTokenBytes(string drivePath, bool provisionIfMissing = true)
    {
        string tokenPath = Path.Combine(drivePath, "boot", "device.token");
        
        string bootDirectory = Path.GetDirectoryName(tokenPath)!;
        if ((Directory.Exists(bootDirectory) && (File.GetAttributes(bootDirectory) & FileAttributes.ReparsePoint) != 0) ||
            (File.Exists(tokenPath) && (File.GetAttributes(tokenPath) & FileAttributes.ReparsePoint) != 0))
            throw new InvalidDataException("The legacy token path contains a link.");

        // TODO: OPEN-1 - Production should use IronKey/Kingston SDK API to get hardware-bound token
        if (!File.Exists(tokenPath))
        {
            if (!provisionIfMissing)
                throw new FileNotFoundException("The USB has no legacy evidence token.");

            // Auto-provision a random hardware token on first run if missing
            byte[] newToken = new byte[32];
            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
            {
                rng.GetBytes(newToken);
            }
            
            try
            {
                string? bootDir = Path.GetDirectoryName(tokenPath);
                if (bootDir != null && !Directory.Exists(bootDir)) Directory.CreateDirectory(bootDir);
                using var output = new FileStream(tokenPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                output.Write(newToken);
                System.Console.WriteLine($"[HMAC_AUDIT] {System.DateTime.UtcNow:O} | Provisioned new random hardware token at {tokenPath}");
            }
            catch (System.Exception ex)
            {
                System.Console.WriteLine($"[!] Error provisioning token: {ex.Message}");
                throw new System.InvalidOperationException("Cannot proceed without a hardware token.", ex);
            }
            
            return newToken;
        }
        
        using var input = new FileStream(tokenPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] token = new byte[32];
        if (input.Length != token.Length)
            throw new InvalidDataException("The legacy USB token must be 32 bytes.");

        input.ReadExactly(token);
        return token;
    }
    // STUB: Reads a deterministic 32-byte token from /boot/device.token.
    // Returns byte array representing the hardware token.
}
