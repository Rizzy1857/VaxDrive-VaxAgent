using System;
using System.IO;
using System.Security.Cryptography;
using VaxDrive.Models;
using VaxDrive.VaxAgent.Output;
using Xunit;

namespace VaxDrive.VaxAgent.Tests.Output;

public sealed class VaxFileWriterTests
{
    [Fact]
    public void Write_PublishesOneCompleteFileAndRejectsIdentityCollision()
    {
        string root = Path.Combine(Path.GetTempPath(), "vax-writer-" + Guid.NewGuid());
        byte[] encryptionKey = RandomNumberGenerator.GetBytes(32);
        byte[] hmacKey = RandomNumberGenerator.GetBytes(32);
        var result = new ScanResult
        {
            ScanId = "11111111-2222-3333-4444-555555555555",
            DeviceFingerprint = "0011223344556677",
            Timestamp = new DateTime(2026, 10, 5, 1, 2, 3, DateTimeKind.Utc)
        };

        try
        {
            var writer = new VaxFileWriter();
            writer.Write(result, root, encryptionKey, hmacKey);

            string output = Assert.Single(Directory.GetFiles(root, "*.vax", SearchOption.AllDirectories));
            Assert.Equal("VAX1", System.Text.Encoding.ASCII.GetString(File.ReadAllBytes(output), 0, 4));
            Assert.Empty(Directory.GetFiles(root, "*.tmp", SearchOption.AllDirectories));
            Assert.Throws<IOException>(() => writer.Write(result, root, encryptionKey, hmacKey));
            Assert.Empty(Directory.GetFiles(root, "*.tmp", SearchOption.AllDirectories));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(hmacKey);
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }
}
