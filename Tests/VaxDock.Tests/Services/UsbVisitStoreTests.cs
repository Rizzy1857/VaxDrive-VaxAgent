using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class UsbVisitStoreTests
{
    [Fact]
    public void CheckpointSurvivesRestartAndRejectsReplayConflictsAndRevocation()
    {
        string directory = Directory.CreateTempSubdirectory("vax-visit-").FullName;
        string db = Path.Combine(directory, "visit.db");
        try
        {
            var registry = new UsbRegistry(db, DockSession.Engineering);
            Assert.True(registry.Enroll("volume-fixture", "Fixture"));
            string registration = Assert.Single(registry.List()).Id;
            using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var wrongWorkstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var recipient = RSA.Create(3072);
            var workstationId = Guid.NewGuid();
            var now = DateTimeOffset.UtcNow;
            var issue = new UsbIssue(2, Guid.ParseExact(registration, "N"), Guid.NewGuid(), 1,
                now, now.AddMinutes(1), "fixture", new("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
                workstationId, SignedUsbRecords.KeyDigest(workstation));
            byte[] Sign(byte[] bytes) => issuer.SignData(bytes, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var (baseline, signature) = SignedUsbRecords.SignIssue(issue, issuer, now);
            var visits = new UsbVisitStore(db, DockSession.Engineering);
            var reusedKey = issue with { WorkstationKeyDigest = SignedUsbRecords.KeyDigest(issuer) };
            Assert.Throws<InvalidDataException>(() => SignedUsbRecords.SignIssue(reusedKey, issuer, now));
            byte[] reusedPayload = JsonSerializer.SerializeToUtf8Bytes(reusedKey);
            Assert.Throws<InvalidDataException>(() =>
                visits.Reserve(registration, workstationId, reusedPayload, Sign(reusedPayload), issuer, issuer, now));
            byte[] legacy = JsonSerializer.SerializeToUtf8Bytes(issue with
                { Version = 1, WorkstationId = null, WorkstationKeyDigest = null });
            Assert.Throws<InvalidDataException>(() =>
                visits.Reserve(registration, workstationId, legacy, Sign(legacy), issuer, workstation, now));
            Assert.Throws<InvalidDataException>(() =>
                visits.Reserve(registration, Guid.NewGuid(), baseline, signature, issuer, workstation, now));
            Assert.Throws<InvalidDataException>(() =>
                visits.Reserve(registration, workstationId, baseline, signature, issuer, wrongWorkstation, now));
            Assert.Null(visits.FindReturnVisit("volume-fixture"));
            Execute("""
                CREATE TRIGGER fail_reservation BEFORE INSERT ON UsbReservationAudit
                BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;
                """);
            Assert.Throws<SqliteException>(() =>
                visits.Reserve(registration, workstationId, baseline, signature, issuer, workstation, now));
            Assert.Empty(visits.RecentVisits(registration));
            Execute("DROP TRIGGER fail_reservation");
            Assert.Equal(issue, visits.Reserve(registration, workstationId, baseline, signature, issuer, workstation, now));
            Assert.Equal(issue, visits.Reserve(registration, workstationId, baseline, signature, issuer, workstation, now));

            byte[] conflicting = JsonSerializer.SerializeToUtf8Bytes(issue with { VisitId = Guid.NewGuid(), Sequence = 2 });
            Assert.Throws<InvalidDataException>(() =>
                visits.Reserve(registration, workstationId, conflicting, Sign(conflicting), issuer, workstation, now));

            byte[] result = Vax2Envelope.Encrypt("fixture"u8, Guid.NewGuid(), recipient, 2, SHA256.HashData("build"u8));
            var first = SignedUsbRecords.SignReceipt(issue, baseline, workstationId, Guid.NewGuid(), 1, null, result, workstation);
            Assert.Throws<CryptographicException>(() =>
                visits.RecordVerifiedReceipt(issue.VisitId, first.Payload, first.Signature, result, wrongWorkstation));
            void Execute(string sql)
            {
                using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db }.ToString());
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = sql;
                command.ExecuteNonQuery();
            }

            Execute("""
                CREATE TRIGGER corrupt_archive AFTER INSERT ON UsbEvidenceArchive
                BEGIN
                    UPDATE UsbEvidenceArchive SET EncryptedResult = X'00'
                    WHERE VisitId = NEW.VisitId AND Sequence = NEW.Sequence;
                END;
                """);
            Assert.Throws<InvalidDataException>(() =>
                visits.RecordVerifiedReceipt(issue.VisitId, first.Payload, first.Signature, result, workstation));
            Assert.Throws<InvalidDataException>(() => visits.ReadArchive(issue.VisitId, 1));
            Execute("DROP TRIGGER corrupt_archive");
            Assert.Equal(1, visits.RecordVerifiedReceipt(issue.VisitId, first.Payload, first.Signature, result, workstation).Sequence);

            visits = new UsbVisitStore(db, DockSession.Engineering);
            Assert.Equal(result, visits.ReadArchive(issue.VisitId, 1));
            Assert.Throws<InvalidDataException>(() =>
                visits.RecordVerifiedReceipt(issue.VisitId, first.Payload, first.Signature, result, workstation));
            var second = SignedUsbRecords.SignReceipt(issue, baseline, workstationId, Guid.NewGuid(), 2,
                Convert.ToHexString(SHA256.HashData(first.Payload)), result, workstation);
            Assert.Equal(2, visits.RecordVerifiedReceipt(issue.VisitId, second.Payload, second.Signature, result, workstation).Sequence);
            string checkpoint = Convert.ToHexString(SHA256.HashData(second.Payload));
            string resultDigest = Convert.ToHexString(SHA256.HashData(result));
            Assert.Throws<InvalidDataException>(() => visits.CloseReturnedVisit(issue.VisitId, 1, checkpoint, now));
            Assert.Throws<InvalidDataException>(() => visits.CloseReturnedVisit(issue.VisitId, 2, checkpoint, now));
            Assert.Throws<InvalidDataException>(() => visits.RecordRetiredResult(issue.VisitId, 1, "volume-fixture", new string('0', 64), now));
            Assert.Throws<InvalidDataException>(() =>
                visits.RecordRetiredResult(issue.VisitId, 1, "volume-fixture", resultDigest, now));
            Assert.Throws<InvalidDataException>(() =>
                visits.PrepareCleanup(issue.VisitId, 1, "volume-replacement", resultDigest, now));
            visits.PrepareCleanup(issue.VisitId, 1, "volume-fixture", resultDigest, now);
            visits = new UsbVisitStore(db, DockSession.Engineering);
            Assert.Null(visits.CleanupIntent(issue.VisitId, 1, "volume-replacement"));
            Assert.Equal(resultDigest, visits.CleanupIntent(issue.VisitId, 1, "volume-fixture"));
            visits.PrepareCleanup(issue.VisitId, 1, "volume-fixture", resultDigest, now);
            visits.RecordRetiredResult(issue.VisitId, 1, "volume-fixture", resultDigest, now);
            visits = new UsbVisitStore(db, DockSession.Engineering);
            Assert.Throws<InvalidDataException>(() => visits.CloseReturnedVisit(issue.VisitId, 2, checkpoint, now));
            visits.RecordRetiredResult(issue.VisitId, 1, "volume-fixture", resultDigest, now);
            visits.PrepareCleanup(issue.VisitId, 2, "volume-fixture", resultDigest, now);
            visits.RecordRetiredResult(issue.VisitId, 2, "volume-fixture", resultDigest, now);
            var field = new UsbVisitStore(db, DockSession.FromRoles("operator", ["FieldEngineer"]));
            Assert.Throws<UnauthorizedAccessException>(() => field.RecentVisits(registration));
            var auditor = new UsbVisitStore(db, DockSession.FromRoles("reader", ["Auditor"]));
            Assert.Throws<UnauthorizedAccessException>(() => auditor.CloseReturnedVisit(issue.VisitId, 2, checkpoint, now));
            field.CloseReturnedVisit(issue.VisitId, 2, checkpoint, now);
            visits.CloseReturnedVisit(issue.VisitId, 2, checkpoint, now);
            var history = new UsbVisitStore(db, DockSession.FromRoles("admin", ["Administrator"]));
            var closed = Assert.Single(history.RecentVisits(registration));
            Assert.Equal("operator", closed.ClosedBy);
            Assert.Equal("Closed", closed.Status);
            Assert.Equal(2L, closed.Retired);
            Assert.Empty(history.RecentVisits(Guid.NewGuid().ToString("N")));
            Assert.Equal(result, visits.ReadArchive(issue.VisitId, 2));
            Assert.Throws<InvalidDataException>(() =>
                visits.Reserve(registration, workstationId, baseline, signature, issuer, workstation, now));
            var nextIssue = JsonSerializer.Deserialize<UsbIssue>(conflicting)!;
            var media = new DockMedia(@"E:\", "volume-fixture");
            Assert.Equal(0, UsbReturnImport.Import(visits, media, null, CancellationToken.None));
            Assert.Throws<InvalidDataException>(() =>
                UsbReturnImport.Import(visits, media, issue.VisitId, CancellationToken.None));
            Assert.Equal(nextIssue,
                visits.Reserve(registration, workstationId, conflicting, Sign(conflicting), issuer, workstation, now));
            Assert.Throws<InvalidDataException>(() =>
                UsbReturnImport.Import(visits, media, null, CancellationToken.None));
            Assert.Throws<InvalidDataException>(() =>
                UsbReturnImport.Import(visits, media, issue.VisitId, CancellationToken.None));
            Assert.Throws<InvalidDataException>(() =>
                UsbReturnImport.Import(visits, media, nextIssue.VisitId, CancellationToken.None,
                    new UsbClosureCheckpoint(issue.VisitId, 2, checkpoint)));

            string restoredDb = Path.Combine(directory, "restored.db");
            using (var source = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = db }.ToString()))
            using (var restored = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = restoredDb }.ToString()))
            {
                source.Open();
                restored.Open();
                source.BackupDatabase(restored);
                using var check = restored.CreateCommand();
                check.CommandText = "PRAGMA integrity_check";
                Assert.Equal("ok", check.ExecuteScalar());
            }

            var recovered = new UsbVisitStore(restoredDb, DockSession.Engineering);
            Assert.Equal(result, recovered.ReadArchive(issue.VisitId, 1));
            Assert.Equal(result, recovered.ReadArchive(issue.VisitId, 2));
            Assert.Null(recovered.FindClosureCheckpoint("volume-fixture"));
            Assert.Equal(nextIssue.VisitId, recovered.FindReturnVisit("volume-fixture")?.Id);
            Assert.Throws<InvalidDataException>(() =>
                recovered.Reserve(registration, workstationId, baseline, signature, issuer, workstation, now));

            Assert.True(registry.Retire(registration, "Revoked", "Fixture revocation"));
            Assert.Throws<InvalidDataException>(() =>
                visits.RecordVerifiedReceipt(issue.VisitId, second.Payload, second.Signature, result, workstation));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(directory, recursive: true);
        }
    }
}
