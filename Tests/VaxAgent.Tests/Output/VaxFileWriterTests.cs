using System;
using System.IO;
using System.Security.Cryptography;
using VaxDrive.Models;
using VaxDrive.VaxAgent.Output;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Usb;
using Xunit;

namespace VaxDrive.VaxAgent.Tests.Output;

public sealed class VaxFileWriterTests
{
    [Fact]
    public void FieldVisitWritesVerifiableReceiptAndBlocksSecondResult()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var results = root.CreateSubdirectory("results").FullName;
            var verification = root.CreateSubdirectory("verification");
            using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var worker = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var recipient = new Vax2RecipientKey(Guid.NewGuid(), RSA.Create(3072));
            var now = DateTimeOffset.UtcNow;
            var station = Guid.NewGuid();
            var issue = new UsbIssue(2, Guid.NewGuid(), Guid.NewGuid(), 1, now, now.AddMinutes(10), "demo",
                new UsbFile("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
                station, SignedUsbRecords.KeyDigest(worker));
            var signed = SignedUsbRecords.SignIssue(issue, issuer, now);
            File.WriteAllBytes(Path.Combine(verification.FullName, "manifest.json"), signed.Payload);

            // The Windows extended path prefix disables dot-segment normalization.
            string visitRoot = OperatingSystem.IsWindows() ? @"\\?\" + root.FullName : root.FullName;
            var scan = new ScanResult();
            FieldVisit.PublishResult(issue, signed.Payload, worker, scan, visitRoot, recipient, SHA256.HashData([1]), () => { }, () => { });
            string prefix = Path.Combine(results, Guid.Parse(scan.ScanId).ToString("N"));
            var receipt = SignedUsbRecords.VerifyReceiptAndResult(File.ReadAllBytes(prefix + ".receipt.json"),
                File.ReadAllBytes(prefix + ".receipt.sig"), worker, issue,
                Convert.ToHexString(SHA256.HashData(signed.Payload)), station, 1, null,
                File.ReadAllBytes(prefix + ".vax"));
            Assert.Equal(Guid.Parse(scan.ScanId), receipt.ScanId);
            Assert.Throws<IOException>(() => FieldVisit.PublishResult(issue, signed.Payload, worker, scan, visitRoot, recipient, SHA256.HashData([1]), () => { }, () => { }));
        }
        finally { root.Delete(true); }
    }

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
