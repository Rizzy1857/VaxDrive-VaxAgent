using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

[Collection("Database")]
public sealed class UsbReturnImportTests
{
    [Fact]
    public void ImportsVerifiedEvidenceFromReservedVisitAndRetriesWithoutDuplicate()
    {
        string directory = Directory.CreateTempSubdirectory("vax-return-").FullName;
        try
        {
            string db = Path.Combine(directory, "dock.db");
            const string volume = "fixture-volume";
            DatabaseBootstrap.Initialize(db);
            var registry = new UsbRegistry(db, DockSession.Engineering);
            Assert.True(registry.Enroll(volume, "Fixture"));
            string media = Assert.Single(registry.List()).Id;
            var store = new UsbVisitStore(db, DockSession.FromRoles("first operator", ["FieldEngineer"]));
            using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var key = RSA.Create(3072);
            Guid recipient = Guid.NewGuid();
            Guid workstationId = Guid.NewGuid();
            var now = DateTimeOffset.UtcNow;
            var issue = new UsbIssue(2, Guid.ParseExact(media, "N"), Guid.NewGuid(), 1, now, now.AddHours(1),
                "fixture", new("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
                workstationId, SignedUsbRecords.KeyDigest(workstation));
            var (baseline, signature) = SignedUsbRecords.SignIssue(issue, issuer, now);
            store.Reserve(media, workstationId, baseline, signature, issuer, workstation, now);
            var visit = Assert.IsType<UsbReturnVisit>(store.FindReturnVisit(volume));
            Guid scanId = Guid.NewGuid();
            var scan = new ScanResult { ScanId = scanId.ToString("D"), Timestamp = now.UtcDateTime,
                DeviceFingerprint = "fixture-host", EvidenceSchemaVersion = 1, ScanCompleteness = "100%",
                InstalledSoftware = [new SoftwareEntry { DisplayName = "Fixture Engineering Suite" }] };
            var files = new Dictionary<string, byte[]>
            {
                [Path.Combine("verification", "manifest.json")] = baseline,
                [Path.Combine("verification", "manifest.sig")] = signature
            };
            string resultPath = Path.Combine("results", $"{scanId:N}.vax");
            string receiptPath = Path.Combine("results", $"{scanId:N}.receipt.json");
            string receiptSignaturePath = Path.Combine("results", $"{scanId:N}.receipt.sig");
            byte[]? Read(string path, int _) => files.GetValueOrDefault(path);
            Vax2RecipientKey Resolve(Guid id) => new(id, RSA.Create(key.ExportParameters(true)));
            string?[] names = [Path.GetFileName(resultPath), Path.GetFileName(receiptPath), Path.GetFileName(receiptSignaturePath)];

            void Stage(int envelopeSchema)
            {
                byte[] result = Vax2Envelope.Encrypt(JsonSerializer.SerializeToUtf8Bytes(scan), recipient, key,
                    envelopeSchema, SHA256.HashData("build"u8));
                var signed = SignedUsbRecords.SignReceipt(issue, baseline, workstationId, scanId, 1, null, result, workstation);
                files[resultPath] = result;
                files[receiptPath] = signed.Payload;
                files[receiptSignaturePath] = signed.Signature;
            }

            UsbReturnImport.VerifyIssueCopies(visit, Read);
            Stage(2);
            Assert.Throws<InvalidDataException>(() => UsbReturnImport.ImportReceipts(store, visit, volume, names, Read, Resolve));
            Assert.Null(store.FindRecordedReceipt(visit.Id, 1));
            Stage(1);
            using var command = DatabaseBootstrap.GetConnection().CreateCommand();
            command.CommandText = """
                CREATE TRIGGER fail_archive BEFORE INSERT ON UsbEvidenceArchive
                BEGIN SELECT RAISE(ABORT, 'fixture archive failure'); END
                """;
            command.ExecuteNonQuery();
            Assert.Throws<SqliteException>(() => UsbReturnImport.ImportReceipts(store, visit, volume, names, Read, Resolve));
            command.CommandText = "SELECT COUNT(*) FROM Scans";
            Assert.Equal(0L, command.ExecuteScalar());
            command.CommandText = "SELECT COUNT(*) FROM DockAuditOutbox";
            Assert.Equal(0L, command.ExecuteScalar());
            command.CommandText = "SELECT COUNT(*) FROM UsbReceiptArchiveActors";
            Assert.Equal(0L, command.ExecuteScalar());
            Assert.Null(store.FindRecordedReceipt(visit.Id, 1));
            Assert.Empty(ScanRepository.ReadVerifiedSoftwareNames());
            command.CommandText = "DROP TRIGGER fail_archive";
            command.ExecuteNonQuery();
            Assert.Equal(1, UsbReturnImport.ImportReceipts(store, visit, volume, names, Read, Resolve));
            var retryStore = new UsbVisitStore(db, DockSession.FromRoles("second operator", ["Administrator"]));
            Assert.Equal(0, UsbReturnImport.ImportReceipts(retryStore, visit, volume, names, Read, Resolve));
            retryStore.Reserve(media, workstationId, baseline, signature, issuer, workstation, now);
            var visitHistory = Assert.Single(retryStore.RecentVisits(media));
            Assert.Equal("first operator", visitHistory.LatestArchivedBy);
            Assert.Equal("first operator", visitHistory.ReservedBy);
            Assert.Equal(issue.Sequence, visitHistory.IssueSequence);
            Assert.Equal(issue.IssuedAt.UtcDateTime.ToString("O"), visitHistory.IssuedAtUtc);
            Assert.Equal(issue.ExpiresAt.UtcDateTime.ToString("O"), visitHistory.ExpiresAtUtc);
            Assert.Equal(SignedUsbRecords.KeyDigest(issuer), visitHistory.IssuerKeyDigest);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(baseline)), visitHistory.IssueDigest);
            Assert.Equal(files[resultPath], store.ReadArchive(visit.Id, 1));
            command.CommandText = "SELECT EnvelopeTrust || ':' || length(RawJson) FROM Scans";
            Assert.Equal("vax2-signed-workstation:0", command.ExecuteScalar());
            Assert.Equal("Fixture Engineering Suite", Assert.Single(ScanRepository.ReadVerifiedSoftwareNames()));

            var unverified = new ScanResult
            {
                ScanId = Guid.NewGuid().ToString("D"),
                Timestamp = now.UtcDateTime,
                DeviceFingerprint = "unverified-host",
                InstalledSoftware = [new SoftwareEntry { DisplayName = "Unverified Suite" }]
            };
            new ScanRepository().Upsert(unverified, "", 1, "legacy-unknown", new string('A', 64), "unverified.vax");
            Assert.Equal("Fixture Engineering Suite", Assert.Single(ScanRepository.ReadVerifiedSoftwareNames()));
            var history = Assert.Single(new ScanRepository().GetScanHistory("fixture-host"));
            Assert.Equal(ScanRepository.ReceiptVerifiedTrust, history.EnvelopeTrust);
            command.CommandText = "SELECT COUNT(*) FROM DockAuditEvents e JOIN DockAuditOutbox o ON o.EventId = e.EventId WHERE e.ScanId = (SELECT ScanId FROM Scans WHERE DeviceId = 'fixture-host') AND o.AcknowledgedAt IS NULL";
            Assert.Equal(1L, command.ExecuteScalar());
            files[resultPath][^1] ^= 1;
            Assert.Throws<InvalidDataException>(() => UsbReturnImport.ImportReceipts(store, visit, volume, names, Read, Resolve));

            Assert.Null(store.FindClosureCheckpoint(volume));
            files[resultPath][^1] ^= 1;
            string digest = Convert.ToHexString(SHA256.HashData(files[resultPath]));
            store.PrepareCleanup(visit.Id, 1, volume, digest, now);
            store.RecordRetiredResult(visit.Id, 1, volume, digest, now);
            var closure = Assert.IsType<UsbClosureCheckpoint>(store.FindClosureCheckpoint(volume));
            Assert.Throws<InvalidDataException>(() =>
                UsbReturnImport.ImportReceipts(store, visit, volume, names, Read, Resolve, closure));
            Assert.Throws<InvalidDataException>(() =>
                UsbReturnImport.ImportReceipts(store, visit, volume, [], Read, Resolve, closure));
            Assert.Equal(0, UsbReturnImport.ImportReceipts(store, visit, volume, names[1..], Read, Resolve, closure));
            store.CloseReturnedVisit(closure.VisitId, closure.Sequence, closure.ReceiptDigest, now);
            Assert.Null(store.FindClosureCheckpoint(volume));
            Assert.Null(store.FindReturnVisit(volume));
        }
        finally
        {
            DatabaseBootstrap.GetConnection().Dispose();
            SqliteConnection.ClearAllPools();
            Directory.Delete(directory, recursive: true);
        }
    }
}
