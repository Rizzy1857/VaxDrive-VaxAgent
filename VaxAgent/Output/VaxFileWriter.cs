using System;
using System.IO;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.VaxAgent.Crypto;

namespace VaxDrive.VaxAgent.Output;

public sealed class VaxFileWriter
{
    public void Write(ScanResult result, string resultsDirPath, byte[] encKey, byte[] hmacKey)
        => WriteEncrypted(result, resultsDirPath, json => VaxEncryptor.Encrypt(json, encKey, hmacKey));

    internal void WriteVax2(ScanResult result, string resultsDirPath, Vax2RecipientKey recipient, byte[] buildDigest)
        => WriteEncrypted(result, resultsDirPath, json => Vax2Envelope.Encrypt(json, recipient.RecipientId,
            recipient.Key, result.EvidenceSchemaVersion, buildDigest));

    private static void WriteEncrypted(ScanResult result, string resultsDirPath, Func<byte[], byte[]> encrypt)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(result);
        byte[]? encrypted = null;
        string? temporaryPath = null;
        try
        {
            encrypted = encrypt(json);

            string folderName = result.Timestamp.ToString("yyyy-MM-dd");
            string filename = $"{result.Timestamp:yyyyMMddTHHmmssZ}_{result.DeviceFingerprint}_{result.ScanId}.vax";
            string targetDir = Path.Combine(resultsDirPath, folderName);
            Directory.CreateDirectory(targetDir);
            string fullPath = Path.Combine(targetDir, filename);
        
            string absResultDir = Path.GetFullPath(resultsDirPath)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string absFullPath = Path.GetFullPath(fullPath);
            string allowedPrefix = absResultDir + Path.DirectorySeparatorChar;

            if (!absFullPath.StartsWith(allowedPrefix, StringComparison.OrdinalIgnoreCase))
                throw new SecurityException("Output path must be inside the configured results directory.");
            if (File.Exists(absFullPath))
                throw new IOException("A result with the same scan identity already exists.");

            temporaryPath = Path.Combine(targetDir, "." + Guid.NewGuid().ToString("N") + ".vax.tmp");
            using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.WriteThrough))
            {
                stream.Write(encrypted, 0, encrypted.Length);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporaryPath, absFullPath);
            temporaryPath = null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
            if (encrypted != null) CryptographicOperations.ZeroMemory(encrypted);
            if (temporaryPath != null)
            {
                try { File.Delete(temporaryPath); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }
    // Serializes the ScanResult to JSON, encrypts it, and writes the .vax file safely to the drive's /results directory.
    // Returns void. Throws SecurityException if path traversal is attempted.
}
