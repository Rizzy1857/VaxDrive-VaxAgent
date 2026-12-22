using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDrive.VaxDock.Tests.Services;

public sealed class DefinitionAssessmentPreviewTests
{
    private static SoftwareCveRule Rule(string id, string? min, string? max) => new()
    {
        Id = id,
        Match = new RuleMatch { Type = "installed_software", SoftwareName = "Engineering Suite", MinVersion = min, MaxVersion = max }
    };

    [Fact]
    public void ExactAndExclusiveBoundariesUseCollectorMatcher()
    {
        SoftwareEntry[] inventory =
        [
            new() { DisplayName = "Engineering Suite", DisplayVersion = "2.0.0" },
            new() { DisplayName = "Engineering Suite Beta", DisplayVersion = "vendor-build" }
        ];
        var before = new[] { Rule("CVE-2025-1001", "1.0", "2.0"), Rule("CVE-2025-1003", "1.0", "<2.0") };
        var after = new[] { Rule("CVE-2025-1001", "1.0", "<2.0"), Rule("CVE-2025-1002", "2.0", "2.0") };
        var difference = DefinitionAssessmentPreview.Compare(inventory, before, after);
        Assert.Equal(1, difference.Added);
        Assert.Equal(1, difference.Removed);
        Assert.Equal(0, difference.Unchanged);
        Assert.Equal(1, difference.UnsupportedBefore);
        Assert.Equal(1, difference.UnsupportedAfter);
        Assert.Equal("CVE-2025-1002", Assert.Single(difference.AddedIds));
        Assert.Equal("CVE-2025-1001", Assert.Single(difference.RemovedIds));
    }

    [Fact]
    public void ReadsLatestEncryptedVerifiedInventoryWithoutChangingArchive()
    {
        string directory = Directory.CreateTempSubdirectory("definition-preview-").FullName;
        try
        {
            string database = Path.Combine(directory, "test.db");
            using var rsa = RSA.Create(3072);
            var recipient = Guid.NewGuid();
            Guid scanId = Guid.NewGuid();
            var scan = new ScanResult
            {
                ScanId = scanId.ToString("D"), DeviceFingerprint = "synthetic-device", Timestamp = DateTime.UtcNow,
                InstalledSoftware = [new() { DisplayName = "Engineering Suite", DisplayVersion = "2.0.0" }],
                ModuleOutcomes = [new() { Module = "InstalledSoftwareCheck", Status = "succeeded" }]
            };
            byte[] encrypted = Vax2Envelope.Encrypt(JsonSerializer.SerializeToUtf8Bytes(scan),
                recipient, rsa, 2, new byte[32]);
            string hash = Convert.ToHexString(SHA256.HashData(encrypted));
            using (var connection = new SqliteConnection($"Data Source={database};Pooling=False"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = """
                    CREATE TABLE Scans(ScanId TEXT, DeviceId TEXT, Timestamp TEXT, EnvelopeTrust TEXT, Quarantined INT, SourceContentHash TEXT);
                    CREATE TABLE UsbVisitReceipts(ScanId TEXT, VisitId TEXT, Sequence INT);
                    CREATE TABLE UsbEvidenceArchive(VisitId TEXT, Sequence INT, SourceDigest TEXT, EncryptedResult BLOB);
                    INSERT INTO Scans VALUES(@old, @device, '2001-01-01', @trust, 0, @hash);
                    INSERT INTO Scans VALUES(@scan, @device, @time, @trust, 0, @hash);
                    INSERT INTO Scans VALUES(@unavailable, 'missing-device', @time, @trust, 0, @hash);
                    INSERT INTO Scans VALUES(@quarantined, 'quarantined-device', @time, @trust, 1, @hash);
                    INSERT INTO UsbVisitReceipts VALUES(@receipt, 'synthetic-visit', 1);
                    INSERT INTO UsbEvidenceArchive VALUES('synthetic-visit', 1, @hash, @encrypted);
                    """;
                command.Parameters.AddWithValue("@old", Guid.NewGuid().ToString("D"));
                command.Parameters.AddWithValue("@scan", scan.ScanId);
                command.Parameters.AddWithValue("@unavailable", Guid.NewGuid().ToString("D"));
                command.Parameters.AddWithValue("@quarantined", Guid.NewGuid().ToString("D"));
                command.Parameters.AddWithValue("@device", scan.DeviceFingerprint);
                command.Parameters.AddWithValue("@time", scan.Timestamp.ToString("O"));
                command.Parameters.AddWithValue("@trust", ScanRepository.ReceiptVerifiedTrust);
                command.Parameters.AddWithValue("@receipt", scanId.ToString("N"));
                command.Parameters.AddWithValue("@hash", hash);
                command.Parameters.AddWithValue("@encrypted", encrypted);
                command.ExecuteNonQuery();
            }

            byte[] databaseBefore = File.ReadAllBytes(database);
            var key = rsa.ExportParameters(true);
            var summary = DefinitionAssessmentPreview.Run(database,
                [Rule("CVE-2025-1001", "1.0", "2.0")],
                [Rule("CVE-2025-1001", "1.0", "<2.0"), Rule("CVE-2025-1002", "2.0", "2.0")],
                id =>
                {
                    Assert.Equal(recipient, id);
                    var copy = RSA.Create();
                    copy.ImportParameters(key);
                    return new Vax2RecipientKey(id, copy);
                }, CancellationToken.None);
            Assert.Equal(2, summary.Available);
            Assert.Equal(1, summary.Examined);
            Assert.Equal(1, summary.Unavailable);
            Assert.Equal(1, summary.Added);
            Assert.Equal(1, summary.Removed);
            Assert.Equal(databaseBefore, File.ReadAllBytes(database));
        }
        finally { Directory.Delete(directory, true); }
    }
}
