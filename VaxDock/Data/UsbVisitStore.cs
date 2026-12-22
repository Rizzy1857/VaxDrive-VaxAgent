using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using VaxDrive.Shared.Usb;
using VaxDrive.Shared.Definitions;
using VaxDrive.VaxDock.Services;
using VaxDrive.Shared.Evidence;

namespace VaxDrive.VaxDock.Data;

internal sealed record PendingUsbCleanup(Guid VisitId, long Sequence, Guid ScanId, long Length);

internal sealed record UsbReturnVisit(Guid Id, byte[] Issue, byte[] Signature, byte[] WorkstationKey);
internal sealed record UsbClosureCheckpoint(Guid VisitId, long Sequence, string ReceiptDigest);
internal sealed record ClosedUsbMetadata(Guid VisitId, IReadOnlyDictionary<string, byte[]> Files, bool CleanupStarted, bool CleanupCompleted);
internal sealed record StoredUsbReceipt(byte[] Payload, byte[] Signature, bool Retired);

internal sealed record UsbVisitSummary(string VisitId, string WorkstationId, long Verified, long Retired,
    string? ClosedAt, string? ClosedBy, string? LatestArchivedBy, long IssueSequence,
    string? ReservedBy, string? IssuedAtUtc, string? ExpiresAtUtc, string? IssuerKeyDigest, string? IssueDigest, bool ExpiredEmptyClosure = false)
{
    public string Status => ClosedAt != null ? (ExpiredEmptyClosure ? "Expired - no evidence" : "Closed") :
        DateTimeOffset.TryParse(ExpiresAtUtc, out var expiry) && expiry <= DateTimeOffset.UtcNow ? "Overdue - reconcile" : Verified == 0 ? "Reserved" :
        Verified > Retired ? "Cleanup pending" : "Awaiting closure";
}

internal sealed record EmployeeVisitSummary(string AssetLabel, string MediaId, string VisitId, string WorkstationId,
    string? IssuedAtUtc, string? ExpiresAtUtc, string? ClosedAt, long Verified, long Retired, bool ExpiredEmpty)
{
    public string Status { get; } = ClosedAt is not null ? (ExpiredEmpty ? "Expired - no evidence" : "Closed") :
        DateTimeOffset.TryParse(ExpiresAtUtc, out var expiry) && expiry <= DateTimeOffset.UtcNow ? "Overdue - reconcile" :
        Verified == 0 ? "Checked out" : Verified > Retired ? "Cleanup pending" : "Awaiting closure";

    public string IssuedDisplay => FormatDate(IssuedAtUtc);
    public string ExpiresDisplay => FormatDate(ExpiresAtUtc);

    public string Remaining
    {
        get
        {
            if (ClosedAt is not null) return "Closed";
            if (!DateTimeOffset.TryParse(ExpiresAtUtc, out var expiry)) return "Unavailable";
            TimeSpan remaining = expiry - DateTimeOffset.UtcNow;
            return remaining <= TimeSpan.Zero ? "Expired" :
                $"{(int)remaining.TotalHours:00}:{remaining.Minutes:00}:{remaining.Seconds:00}";
        }
    }

    private static string FormatDate(string? value) =>
        DateTimeOffset.TryParse(value, out var time) ? time.ToString("u") : "Unavailable";
}

internal sealed record ConnectedUsbSummary(string MediaId, string AssetLabel, string RegistrationStatus, bool HasOpenVisit);

internal sealed class UsbVisitStore
{
    private readonly string _connectionString;

    private readonly DockSession _session;

    internal UsbVisitStore(string databasePath, DockSession session)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _connectionString = new SqliteConnectionStringBuilder { DataSource = databasePath, ForeignKeys = true }.ToString();
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS UsbDefinitionCheckpoint (
                Id INTEGER PRIMARY KEY CHECK (Id = 1),
                Sequence INTEGER NOT NULL CHECK (Sequence > 0),
                InventoryDigest TEXT NOT NULL CHECK (length(InventoryDigest) = 64)
            );
            CREATE TABLE IF NOT EXISTS UsbVisits (
                VisitId TEXT PRIMARY KEY NOT NULL,
                MediaId TEXT NOT NULL REFERENCES UsbRegistrations(Id),
                WorkstationId TEXT NOT NULL,
                WorkstationKeyDigest TEXT NOT NULL,
                IssueSequence INTEGER NOT NULL,
                IssuePayload BLOB NOT NULL,
                IssueSignature BLOB NOT NULL,
                LastSequence INTEGER NOT NULL DEFAULT 0,
                LastReceiptDigest TEXT,
                UNIQUE (MediaId, IssueSequence)
            );
            DROP INDEX IF EXISTS UsbVisits_OneReservationPerMedia;
            CREATE TABLE IF NOT EXISTS UsbVisitReceipts (
                VisitId TEXT NOT NULL REFERENCES UsbVisits(VisitId),
                Sequence INTEGER NOT NULL,
                ScanId TEXT NOT NULL UNIQUE,
                Payload BLOB NOT NULL,
                Signature BLOB NOT NULL,
                PRIMARY KEY (VisitId, Sequence)
            );
            CREATE TABLE IF NOT EXISTS UsbEvidenceArchive (
                VisitId TEXT NOT NULL,
                Sequence INTEGER NOT NULL,
                SourceDigest TEXT NOT NULL,
                EncryptedResult BLOB NOT NULL,
                PRIMARY KEY (VisitId, Sequence),
                FOREIGN KEY (VisitId, Sequence) REFERENCES UsbVisitReceipts(VisitId, Sequence)
            );
            CREATE TABLE IF NOT EXISTS UsbReceiptArchiveActors (
                VisitId TEXT NOT NULL,
                Sequence INTEGER NOT NULL,
                AccountName TEXT NOT NULL,
                ArchivedAtUtc TEXT NOT NULL,
                PRIMARY KEY (VisitId, Sequence),
                FOREIGN KEY (VisitId, Sequence) REFERENCES UsbEvidenceArchive(VisitId, Sequence)
            );
            CREATE TABLE IF NOT EXISTS UsbCleanupIntents (
                VisitId TEXT NOT NULL,
                Sequence INTEGER NOT NULL,
                VolumePath TEXT NOT NULL,
                SourceDigest TEXT NOT NULL,
                PreparedAt TEXT NOT NULL,
                PRIMARY KEY (VisitId, Sequence),
                FOREIGN KEY (VisitId, Sequence) REFERENCES UsbEvidenceArchive(VisitId, Sequence)
            );
            CREATE TABLE IF NOT EXISTS UsbVisitCleanup (
                VisitId TEXT NOT NULL,
                Sequence INTEGER NOT NULL,
                SourceDigest TEXT NOT NULL,
                RetiredAt TEXT NOT NULL,
                PRIMARY KEY (VisitId, Sequence),
                FOREIGN KEY (VisitId, Sequence) REFERENCES UsbEvidenceArchive(VisitId, Sequence)
            );
            CREATE TABLE IF NOT EXISTS UsbVisitClosures (
                VisitId TEXT PRIMARY KEY NOT NULL REFERENCES UsbVisits(VisitId),
                ClosedAt TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS UsbVisitClosureActors (
                VisitId TEXT PRIMARY KEY NOT NULL REFERENCES UsbVisitClosures(VisitId),
                SessionName TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS UsbExpiredEmptyClosures (
                VisitId TEXT PRIMARY KEY REFERENCES UsbVisitClosures(VisitId),
                Reason TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS UsbClosedMetadataCleanup (
                VisitId TEXT PRIMARY KEY NOT NULL REFERENCES UsbVisitClosures(VisitId),
                StartedBy TEXT NOT NULL, StartedAt TEXT NOT NULL,
                CompletedBy TEXT, CompletedAt TEXT
            );
            CREATE TABLE IF NOT EXISTS UsbVisitWorkstationKeys (
                VisitId TEXT PRIMARY KEY NOT NULL REFERENCES UsbVisits(VisitId),
                PublicKey BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS UsbReservationAudit (
                VisitId TEXT PRIMARY KEY NOT NULL REFERENCES UsbVisits(VisitId),
                ReservedBy TEXT NOT NULL,
                IssuedAtUtc TEXT NOT NULL,
                ExpiresAtUtc TEXT NOT NULL,
                IssuerKeyDigest TEXT NOT NULL,
                IssueDigest TEXT NOT NULL
            );
            """;
        command.ExecuteNonQuery();
        transaction.Commit();
    }

    internal void AcceptVerifiedDefinitions(UsbDefinitionInventory inventory)
    {
        _session.ConfirmMediaAccess();
        string digest = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(inventory)));
        using var connection = Open();
        using var command = connection.CreateCommand();
        // One sequence across publisher rotation, matching the machine-wide definition policy.
        command.CommandText = """
            INSERT INTO UsbDefinitionCheckpoint (Id, Sequence, InventoryDigest)
            VALUES (1, @sequence, @digest)
            ON CONFLICT(Id) DO UPDATE SET
                Sequence = excluded.Sequence, InventoryDigest = excluded.InventoryDigest
            WHERE excluded.Sequence > UsbDefinitionCheckpoint.Sequence
               OR (excluded.Sequence = UsbDefinitionCheckpoint.Sequence
                   AND excluded.InventoryDigest = UsbDefinitionCheckpoint.InventoryDigest)
            """;
        command.Parameters.AddWithValue("@sequence", inventory.Sequence);
        command.Parameters.AddWithValue("@digest", digest);
        if (command.ExecuteNonQuery() != 1)
            throw new InvalidDataException("Definition sequence is older than Dock's checkpoint or conflicts with an accepted inventory.");
    }

    internal long NextIssueSequence(Guid mediaId)
    {
        _session.ConfirmMediaAccess();
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT COALESCE(MAX(IssueSequence), 0) FROM UsbVisits WHERE MediaId = @media";
        command.Parameters.AddWithValue("@media", mediaId.ToString("N"));
        return checked((long)command.ExecuteScalar()! + 1);
    }

    internal UsbIssue Reserve(string registrationId, Guid workstationId, byte[] payload, byte[] signature,
        ECDsa trustedIssuer, ECDsa enrolledWorkstationKey, DateTimeOffset now)
    {
        if (!_session.Allows(DockPermission.MaintainMedia))
            throw new System.Security.SecurityException("This Dock role cannot reserve a USB visit.");
        if (!Guid.TryParseExact(registrationId, "N", out Guid mediaId) || workstationId == Guid.Empty)
            throw new InvalidDataException("An enrolled media ID and assigned workstation are required.");

        if (enrolledWorkstationKey.KeySize != 256)
            throw new InvalidDataException("The enrolled workstation key must be P-256.");

        UsbIssue issue = SignedUsbRecords.VerifyIssue(payload, signature, trustedIssuer, mediaId, 1, now);
        string keyDigest = SignedUsbRecords.KeyDigest(enrolledWorkstationKey);
        string issuerDigest = SignedUsbRecords.KeyDigest(trustedIssuer);
        if (issue.Version == 2 && (issue.WorkstationId != workstationId ||
            !string.Equals(issue.WorkstationKeyDigest, keyDigest, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("The signed workstation assignment differs from enrollment.");
        if (issue.EmployeeReference is not null && issue.EmployeeReference != _session.EmployeeReference)
            throw new InvalidDataException("The signed visit is assigned to another Dock employee.");
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO UsbVisits (VisitId, MediaId, WorkstationId, WorkstationKeyDigest, IssueSequence, IssuePayload, IssueSignature)
            SELECT @visit, Id, @workstation, @keyDigest, @sequence, @payload, @signature
            FROM UsbEligibleRegistrations WHERE Id = @media AND Status = 'Active'
              AND NOT EXISTS (
                SELECT 1 FROM UsbVisits v LEFT JOIN UsbVisitClosures c ON c.VisitId = v.VisitId
                WHERE v.MediaId = @media AND (c.VisitId IS NULL OR v.IssueSequence >= @sequence)
              )
            ON CONFLICT DO NOTHING
            """;
        command.Parameters.AddWithValue("@visit", issue.VisitId.ToString("N"));
        command.Parameters.AddWithValue("@media", registrationId);
        command.Parameters.AddWithValue("@workstation", workstationId.ToString("N"));
        command.Parameters.AddWithValue("@keyDigest", keyDigest);
        command.Parameters.AddWithValue("@sequence", issue.Sequence);
        command.Parameters.AddWithValue("@payload", payload);
        command.Parameters.AddWithValue("@signature", signature);
        // Legacy records may only retry an identical, already persisted reservation.
        if (issue.Version == 1 || command.ExecuteNonQuery() == 0)
        {
            command.CommandText = """
                SELECT EXISTS(SELECT 1 FROM UsbVisits v JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
                WHERE v.VisitId = @visit AND v.MediaId = @media AND v.WorkstationId = @workstation
                  AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = v.VisitId)
                  AND v.WorkstationKeyDigest = @keyDigest AND v.IssuePayload = @payload AND v.IssueSignature = @signature AND r.Status = 'Active')
                """;
            if (Convert.ToInt64(command.ExecuteScalar()) != 1)
                throw new InvalidDataException("Media is inactive or already has a conflicting visit reservation.");
        }

        else
        {
            command.CommandText = """
                INSERT INTO UsbReservationAudit
                    (VisitId, ReservedBy, IssuedAtUtc, ExpiresAtUtc, IssuerKeyDigest, IssueDigest)
                VALUES (@visit, @actor, @issued, @expires, @issuer, @digest)
                """;
            command.Parameters.AddWithValue("@actor", _session.Name);
            command.Parameters.AddWithValue("@issued", issue.IssuedAt.UtcDateTime.ToString("O"));
            command.Parameters.AddWithValue("@expires", issue.ExpiresAt.UtcDateTime.ToString("O"));
            command.Parameters.AddWithValue("@issuer", issuerDigest);
            command.Parameters.AddWithValue("@digest", Convert.ToHexString(SHA256.HashData(payload)));
            command.ExecuteNonQuery();
        }

        command.CommandText = """
            INSERT INTO UsbVisitWorkstationKeys (VisitId, PublicKey) VALUES (@visit, @publicKey)
            ON CONFLICT(VisitId) DO NOTHING
            """;
        command.Parameters.AddWithValue("@publicKey", enrolledWorkstationKey.ExportSubjectPublicKeyInfo());
        command.ExecuteNonQuery();
        transaction.Commit();
        return issue;
    }

    // Commits verified encrypted bytes and their checkpoint. Media cleanup is a separate operation.
    internal UsbReceipt RecordVerifiedReceipt(Guid visitId, byte[] payload, byte[] signature,
        ReadOnlySpan<byte> encryptedResult, ECDsa trustedWorkstationKey, Action<UsbReceipt, SqliteConnection, SqliteTransaction>? indexEvidence = null)
    {
        if (encryptedResult.Length > MaximumArchiveBytes)
            throw new InvalidDataException("Encrypted results exceed the archive size limit.");

        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT v.WorkstationId, v.IssuePayload, v.LastSequence, v.LastReceiptDigest, v.WorkstationKeyDigest
            FROM UsbVisits v JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            WHERE v.VisitId = @visit AND r.Status = 'Active'
              AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = v.VisitId)
            """;
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        Guid workstationId;
        byte[] issuePayload;
        long lastSequence;
        string? previousDigest;
        using (var reader = command.ExecuteReader())
        {
            if (!reader.Read())
                throw new InvalidDataException("No active registration exists for the visit.");

            if (!string.Equals(reader.GetString(4), Convert.ToHexString(SHA256.HashData(trustedWorkstationKey.ExportSubjectPublicKeyInfo())), StringComparison.Ordinal))
                throw new CryptographicException("The receipt signer does not match the workstation reserved for this visit.");

            workstationId = Guid.ParseExact(reader.GetString(0), "N");
            issuePayload = reader.GetFieldValue<byte[]>(1);
            lastSequence = reader.GetInt64(2);
            previousDigest = reader.IsDBNull(3) ? null : reader.GetString(3);
        }

        UsbIssue issue = JsonSerializer.Deserialize<UsbIssue>(issuePayload)
            ?? throw new InvalidDataException("Stored issue payload is missing.");
        if (issue.VisitId != visitId || lastSequence == long.MaxValue)
            throw new InvalidDataException("Stored visit checkpoint is invalid.");

        string issueDigest = Convert.ToHexString(SHA256.HashData(issuePayload));
        UsbReceipt receipt = SignedUsbRecords.VerifyReceiptAndResult(payload, signature, trustedWorkstationKey,
            issue, issueDigest, workstationId, lastSequence + 1, previousDigest, encryptedResult);
        indexEvidence?.Invoke(receipt, connection, transaction);

        command.CommandText = """
            INSERT INTO UsbVisitReceipts (VisitId, Sequence, ScanId, Payload, Signature)
            VALUES (@visit, @sequence, @scan, @payload, @signature)
            ON CONFLICT DO NOTHING
            """;
        command.Parameters.AddWithValue("@sequence", receipt.Sequence);
        command.Parameters.AddWithValue("@scan", receipt.ScanId.ToString("N"));
        command.Parameters.AddWithValue("@payload", payload);
        command.Parameters.AddWithValue("@signature", signature);
        if (command.ExecuteNonQuery() != 1)
            throw new InvalidDataException("The scan ID or receipt sequence is already recorded.");

        command.CommandText = """
            INSERT INTO UsbEvidenceArchive (VisitId, Sequence, SourceDigest, EncryptedResult)
            VALUES (@visit, @sequence, @sourceDigest, @encryptedResult)
            """;
        command.Parameters.AddWithValue("@sourceDigest", receipt.Result.Sha256);
        command.Parameters.AddWithValue("@encryptedResult", encryptedResult.ToArray());
        command.ExecuteNonQuery();

        byte[] readBack = ReadArchive(connection, transaction, visitId, receipt.Sequence);
        if (readBack.Length != receipt.Result.Length || !MatchesDigest(readBack, receipt.Result.Sha256))
            throw new InvalidDataException("Archive read-back does not match the signed result.");

        command.CommandText = """
            UPDATE UsbVisits SET LastSequence = @sequence, LastReceiptDigest = @digest
            WHERE VisitId = @visit AND LastSequence = @previous
            """;
        command.Parameters.AddWithValue("@digest", Convert.ToHexString(SHA256.HashData(payload)));
        command.Parameters.AddWithValue("@previous", lastSequence);
        if (command.ExecuteNonQuery() != 1)
            throw new InvalidDataException("The visit checkpoint changed during verification.");

        if (_session.Managed)
        {
            command.CommandText = """
                INSERT INTO UsbReceiptArchiveActors (VisitId, Sequence, AccountName, ArchivedAtUtc)
                VALUES (@visit, @sequence, @account, @archivedAt)
                """;
            command.Parameters.AddWithValue("@account", _session.Name);
            command.Parameters.AddWithValue("@archivedAt", DateTimeOffset.UtcNow.ToString("O"));
            command.ExecuteNonQuery();
        }

        transaction.Commit();
        return receipt;
    }

    // The VAX2 header and tag plus the maximum wrapped-key length.
    private const int MaximumArchiveBytes = Vax2Envelope.MaximumPlaintextBytes + 76 + 16 + ushort.MaxValue;

    internal byte[] ReadArchive(Guid visitId, long sequence)
    {
        using var connection = Open();
        return ReadArchive(connection, null, visitId, sequence);
    }

    internal UsbReturnVisit RequireUnstartedReservation(string volumePath)
    {
        _session.ConfirmMediaAccess();
        var visit = FindReturnVisit(volumePath)
            ?? throw new InvalidDataException("The volume has no active reservation.");
        if (FindRecordedReceipt(visit.Id, 1) is not null)
            throw new InvalidDataException("A visit with archived receipts cannot be published again.");
        return visit;
    }

    internal UsbReturnVisit? FindReturnVisit(string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT v.VisitId, v.IssuePayload, v.IssueSignature, k.PublicKey, v.WorkstationKeyDigest
            FROM UsbVisits v JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            LEFT JOIN UsbVisitWorkstationKeys k ON k.VisitId = v.VisitId
            WHERE r.VolumePath = @volume AND r.Status = 'Active'
              AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = v.VisitId)
            """;
        command.Parameters.AddWithValue("@volume", volumePath);
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return null;

        if (reader.IsDBNull(3))
            throw new InvalidDataException("The reserved visit has no stored workstation public key.");

        byte[] publicKey = reader.GetFieldValue<byte[]>(3);
        if (!MatchesDigest(publicKey, reader.GetString(4)))
            throw new CryptographicException("The stored workstation public key does not match the visit pin.");

        var visit = new UsbReturnVisit(Guid.ParseExact(reader.GetString(0), "N"),
            reader.GetFieldValue<byte[]>(1), reader.GetFieldValue<byte[]>(2), publicKey);
        if (reader.Read())
            throw new InvalidDataException("More than one active return visit matches this volume.");

        return visit;
    }

    internal StoredUsbReceipt? FindRecordedReceipt(Guid visitId, long sequence)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT r.Payload, r.Signature, c.VisitId FROM UsbVisitReceipts r
            LEFT JOIN UsbVisitCleanup c ON c.VisitId = r.VisitId AND c.Sequence = r.Sequence
            WHERE r.VisitId = @visit AND r.Sequence = @sequence
            """;
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        command.Parameters.AddWithValue("@sequence", sequence);
        using var reader = command.ExecuteReader();
        return reader.Read() ? new(reader.GetFieldValue<byte[]>(0), reader.GetFieldValue<byte[]>(1), !reader.IsDBNull(2)) : null;
    }

    internal IReadOnlyList<PendingUsbCleanup> PendingCleanup(string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT a.VisitId, a.Sequence, receipt.ScanId, length(a.EncryptedResult)
            FROM UsbEvidenceArchive a
            JOIN UsbVisitReceipts receipt ON receipt.VisitId = a.VisitId AND receipt.Sequence = a.Sequence
            JOIN UsbVisits v ON v.VisitId = a.VisitId JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            LEFT JOIN UsbVisitCleanup c ON c.VisitId = a.VisitId AND c.Sequence = a.Sequence
            LEFT JOIN UsbVisitClosures closed ON closed.VisitId = a.VisitId
            WHERE r.VolumePath = @volume AND r.Status = 'Active' AND c.VisitId IS NULL AND closed.VisitId IS NULL
            ORDER BY a.Sequence
            """;
        command.Parameters.AddWithValue("@volume", volumePath);
        using var reader = command.ExecuteReader();
        var items = new List<PendingUsbCleanup>();
        while (reader.Read())
            items.Add(new(Guid.ParseExact(reader.GetString(0), "N"), reader.GetInt64(1),
                Guid.ParseExact(reader.GetString(2), "N"), reader.GetInt64(3)));
        return items;
    }

    internal string? CleanupIntent(Guid visitId, long sequence, string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT i.SourceDigest FROM UsbCleanupIntents i
            JOIN UsbVisits v ON v.VisitId = i.VisitId
            JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            WHERE i.VisitId = @visit AND i.Sequence = @sequence
              AND r.Status = 'Active' AND r.VolumePath = @volume AND i.VolumePath = @volume COLLATE NOCASE
              AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = v.VisitId)
            """;
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        command.Parameters.AddWithValue("@sequence", sequence);
        command.Parameters.AddWithValue("@volume", volumePath);
        return command.ExecuteScalar() as string;
    }

    internal void PrepareCleanup(Guid visitId, long sequence, string volumePath,
        string observedDigest, DateTimeOffset now)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        if (!MatchesDigest(ReadArchive(connection, transaction, visitId, sequence), observedDigest))
            throw new InvalidDataException("The source result does not match its verified archive.");

        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO UsbCleanupIntents (VisitId, Sequence, VolumePath, SourceDigest, PreparedAt)
            SELECT a.VisitId, a.Sequence, r.VolumePath, a.SourceDigest, @now
            FROM UsbEvidenceArchive a JOIN UsbVisits v ON v.VisitId = a.VisitId
            JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            WHERE a.VisitId = @visit AND a.Sequence = @sequence AND r.Status = 'Active'
              AND r.VolumePath = @volume
              AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = v.VisitId)
              AND NOT EXISTS (SELECT 1 FROM UsbVisitCleanup c WHERE c.VisitId = a.VisitId AND c.Sequence = a.Sequence)
            ON CONFLICT DO NOTHING
            """;
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        command.Parameters.AddWithValue("@sequence", sequence);
        command.Parameters.AddWithValue("@volume", volumePath);
        command.Parameters.AddWithValue("@now", now.ToString("O"));
        if (command.ExecuteNonQuery() == 0)
        {
            command.CommandText = """
                SELECT i.SourceDigest FROM UsbCleanupIntents i
                JOIN UsbVisits v ON v.VisitId = i.VisitId
                JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
                WHERE i.VisitId = @visit AND i.Sequence = @sequence AND i.VolumePath = @volume COLLATE NOCASE
                  AND r.VolumePath = @volume AND r.Status = 'Active'
                  AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = v.VisitId)
                  AND NOT EXISTS (SELECT 1 FROM UsbVisitCleanup c WHERE c.VisitId = i.VisitId AND c.Sequence = i.Sequence)
                """;
            if (!string.Equals(command.ExecuteScalar() as string, observedDigest, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The selected USB has no eligible cleanup reservation.");
        }

        transaction.Commit();
    }


    // The return workflow supplies the digest of the exact USB result it retired.
    internal void RecordRetiredResult(Guid visitId, long sequence, string volumePath, string observedDigest, DateTimeOffset now)
    {
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        byte[] archived = ReadArchive(connection, transaction, visitId, sequence);
        if (!MatchesDigest(archived, observedDigest))
            throw new InvalidDataException("The retired USB result does not match its verified archive.");

        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO UsbVisitCleanup (VisitId, Sequence, SourceDigest, RetiredAt)
            SELECT a.VisitId, a.Sequence, a.SourceDigest, @time FROM UsbEvidenceArchive a
            JOIN UsbCleanupIntents i ON i.VisitId = a.VisitId AND i.Sequence = a.Sequence AND i.SourceDigest = a.SourceDigest
            JOIN UsbVisits v ON v.VisitId = a.VisitId JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            WHERE a.VisitId = @visit AND a.Sequence = @sequence AND r.Status = 'Active'
              AND r.VolumePath = @volume AND i.VolumePath = @volume COLLATE NOCASE
              AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = a.VisitId)
            ON CONFLICT DO NOTHING
            """;
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        command.Parameters.AddWithValue("@sequence", sequence);
        command.Parameters.AddWithValue("@time", now.ToString("O"));
        command.Parameters.AddWithValue("@volume", volumePath);
        if (command.ExecuteNonQuery() == 0)
        {
            command.CommandText = """
                SELECT c.SourceDigest FROM UsbVisitCleanup c JOIN UsbCleanupIntents i
                ON i.VisitId = c.VisitId AND i.Sequence = c.Sequence
                WHERE c.VisitId = @visit AND c.Sequence = @sequence AND i.VolumePath = @volume COLLATE NOCASE
                """;
            if (!string.Equals(command.ExecuteScalar() as string, observedDigest, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Cleanup could not be recorded for the visit.");
        }

        transaction.Commit();
    }

    internal UsbClosureCheckpoint? FindClosureCheckpoint(string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT v.VisitId, v.LastSequence, v.LastReceiptDigest
            FROM UsbVisits v JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            WHERE r.VolumePath = @volume AND r.Status = 'Active'
              AND v.LastSequence > 0 AND v.LastReceiptDigest IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures c WHERE c.VisitId = v.VisitId)
              AND v.LastSequence = (SELECT COUNT(*) FROM UsbVisitCleanup c WHERE c.VisitId = v.VisitId)
            """;
        command.Parameters.AddWithValue("@volume", volumePath);
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return null;

        var checkpoint = new UsbClosureCheckpoint(Guid.ParseExact(reader.GetString(0), "N"),
            reader.GetInt64(1), reader.GetString(2));
        if (reader.Read())
            throw new InvalidDataException("More than one reconciled visit matches this USB.");
        return checkpoint;
    }

    internal IReadOnlyList<EmployeeVisitSummary> PersonalVisits()
    {
        if (!_session.Allows(DockPermission.MaintainMedia))
            throw new UnauthorizedAccessException("Personal USB visit history requires media maintenance access.");
        using var connection = Open();
        using var command = connection.CreateCommand();
        // The employee reference is inside the verified, independently stored signed issue.
        // Historical name-only assignments cannot establish that an account SID is the same employee.
        command.CommandText = """
            SELECT r.Label, v.MediaId, v.VisitId, v.WorkstationId, audit.IssuedAtUtc, audit.ExpiresAtUtc,
                   c.ClosedAt, v.LastSequence,
                   (SELECT COUNT(*) FROM UsbVisitCleanup k WHERE k.VisitId = v.VisitId),
                   EXISTS (SELECT 1 FROM UsbExpiredEmptyClosures expired WHERE expired.VisitId = v.VisitId)
            FROM UsbVisits v JOIN UsbRegistrations r ON r.Id = v.MediaId
            JOIN UsbReservationAudit audit ON audit.VisitId = v.VisitId
            LEFT JOIN UsbVisitClosures c ON c.VisitId = v.VisitId
            WHERE CASE WHEN json_valid(CAST(v.IssuePayload AS TEXT))
                THEN json_extract(CAST(v.IssuePayload AS TEXT), '$.EmployeeReference') END = @employee
              AND CASE WHEN json_valid(CAST(v.IssuePayload AS TEXT))
                THEN json_extract(CAST(v.IssuePayload AS TEXT), '$.Version') END = 2
            ORDER BY (c.VisitId IS NULL) DESC, audit.IssuedAtUtc DESC LIMIT 100
            """;
        command.Parameters.AddWithValue("@employee", _session.EmployeeReference);
        using var reader = command.ExecuteReader();
        var visits = new List<EmployeeVisitSummary>();
        while (reader.Read())
            visits.Add(new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.IsDBNull(4) ? null : reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetString(5),
                reader.IsDBNull(6) ? null : reader.GetString(6), reader.GetInt64(7), reader.GetInt64(8), reader.GetBoolean(9)));
        return visits;
    }

    internal ConnectedUsbSummary? ConnectedMedia(string volumePath)
    {
        if (!_session.Allows(DockPermission.MaintainMedia))
            throw new UnauthorizedAccessException("Connected media status requires media maintenance access.");
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT r.Id, r.Label, CASE WHEN r.Status = 'Active' AND EXISTS (SELECT 1 FROM UsbScanHolds h WHERE h.VolumePath = r.VolumePath AND h.ReleasedAt IS NULL) THEN 'Quarantined' ELSE r.Status END,
                EXISTS (SELECT 1 FROM UsbVisits v LEFT JOIN UsbVisitClosures c ON c.VisitId = v.VisitId
                    WHERE v.MediaId = r.Id AND c.VisitId IS NULL)
            FROM UsbRegistrations r WHERE r.VolumePath = @volume
            """;
        command.Parameters.AddWithValue("@volume", volumePath);
        using var reader = command.ExecuteReader();
        return reader.Read() ? new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetBoolean(3)) : null;
    }

    internal IReadOnlyList<UsbVisitSummary> RecentVisits(string mediaId)
    {
        if (!_session.Allows(DockPermission.ManageRegistration))
            throw new UnauthorizedAccessException("USB history requires registration access.");

        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT v.VisitId, v.WorkstationId, v.LastSequence,
                   (SELECT COUNT(*) FROM UsbVisitCleanup k WHERE k.VisitId = v.VisitId),
                   c.ClosedAt, a.SessionName, archive.AccountName, v.IssueSequence,
                   audit.ReservedBy, audit.IssuedAtUtc, audit.ExpiresAtUtc, audit.IssuerKeyDigest, audit.IssueDigest,
                   EXISTS (SELECT 1 FROM UsbExpiredEmptyClosures expired WHERE expired.VisitId = v.VisitId)
            FROM UsbVisits v
            LEFT JOIN UsbReservationAudit audit ON audit.VisitId = v.VisitId
            LEFT JOIN UsbVisitClosures c ON c.VisitId = v.VisitId
            LEFT JOIN UsbVisitClosureActors a ON a.VisitId = c.VisitId
            LEFT JOIN UsbReceiptArchiveActors archive
                ON archive.VisitId = v.VisitId AND archive.Sequence = v.LastSequence
            WHERE v.MediaId = @media
            ORDER BY v.IssueSequence DESC LIMIT 50
            """;
        command.Parameters.AddWithValue("@media", mediaId);
        using var reader = command.ExecuteReader();
        var visits = new List<UsbVisitSummary>();
        while (reader.Read())
            visits.Add(new(reader.GetString(0), reader.GetString(1), reader.GetInt64(2), reader.GetInt64(3),
                reader.IsDBNull(4) ? null : reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetString(5),
                reader.IsDBNull(6) ? null : reader.GetString(6), reader.GetInt64(7),
                reader.IsDBNull(8) ? null : reader.GetString(8), reader.IsDBNull(9) ? null : reader.GetString(9),
                reader.IsDBNull(10) ? null : reader.GetString(10), reader.IsDBNull(11) ? null : reader.GetString(11),
                reader.IsDBNull(12) ? null : reader.GetString(12), reader.GetBoolean(13)));
        return visits;
    }

    internal void CloseExpiredEmptyVisit(string volumePath, UsbReturnVisit visit, string reason, DateTimeOffset now)
    {
        _session.ConfirmRegistrationAccess();
        _session.ConfirmMediaAccess();
        reason = reason.Trim();
        if (reason.Length is < 1 or > 500)
            throw new ArgumentException("Enter a reconciliation reason between 1 and 500 characters.");
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT audit.ExpiresAtUtc
            FROM UsbVisits v JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            JOIN UsbReservationAudit audit ON audit.VisitId = v.VisitId
            WHERE v.VisitId = @visit AND r.VolumePath = @volume AND r.Status = 'Active'
              AND v.IssuePayload = @payload AND v.IssueSignature = @signature
              AND v.LastSequence = 0 AND v.LastReceiptDigest IS NULL
              AND NOT EXISTS (SELECT 1 FROM UsbVisitReceipts receipt WHERE receipt.VisitId = v.VisitId)
              AND NOT EXISTS (SELECT 1 FROM UsbVisitClosures closed WHERE closed.VisitId = v.VisitId)
            """;
        command.Parameters.AddWithValue("@visit", visit.Id.ToString("N"));
        command.Parameters.AddWithValue("@volume", volumePath);
        command.Parameters.AddWithValue("@payload", visit.Issue);
        command.Parameters.AddWithValue("@signature", visit.Signature);
        if (command.ExecuteScalar() is not string expiryText ||
            !DateTimeOffset.TryParse(expiryText, out var expiry) || expiry > now)
            throw new InvalidDataException("Only an expired open visit with no recorded evidence may be reconciled here.");

        command.CommandText = """
            INSERT INTO UsbVisitClosures (VisitId, ClosedAt) VALUES (@visit, @time);
            INSERT INTO UsbVisitClosureActors (VisitId, SessionName) VALUES (@visit, @actor);
            INSERT INTO UsbExpiredEmptyClosures (VisitId, Reason) VALUES (@visit, @reason);
            """;
        command.Parameters.AddWithValue("@time", now.ToString("O"));
        command.Parameters.AddWithValue("@actor", _session.Name);
        command.Parameters.AddWithValue("@reason", reason);
        command.ExecuteNonQuery();
        transaction.Commit();
    }

    internal void CloseReturnedVisit(Guid visitId, long reconciledSequence, string reconciledReceiptDigest, DateTimeOffset now)
    {
        if (!_session.Allows(DockPermission.MaintainMedia))
            throw new UnauthorizedAccessException("Visit closure requires media maintenance access.");
        if (reconciledSequence <= 0)
            throw new InvalidDataException("A verified return checkpoint is required.");

        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT v.LastSequence, v.LastReceiptDigest, c.VisitId
            FROM UsbVisits v LEFT JOIN UsbVisitClosures c ON c.VisitId = v.VisitId
            JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            WHERE v.VisitId = @visit AND r.Status = 'Active'
            """;
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        using (var reader = command.ExecuteReader())
        {
            if (!reader.Read() || reader.GetInt64(0) != reconciledSequence || reader.IsDBNull(1) ||
                !string.Equals(reader.GetString(1), reconciledReceiptDigest, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The reconciled checkpoint does not match the visit.");

            if (!reader.IsDBNull(2))
                return;
        }

        command.CommandText = """
            SELECT Sequence, SourceDigest FROM UsbVisitCleanup WHERE VisitId = @visit ORDER BY Sequence
            """;
        var recordedCleanup = new List<(long Sequence, string Digest)>();
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
                recordedCleanup.Add((reader.GetInt64(0), reader.GetString(1)));
        }

        if (recordedCleanup.Count != reconciledSequence)
            throw new InvalidDataException("Some archived results still require USB cleanup verification.");

        for (int index = 0; index < recordedCleanup.Count; index++)
        {
            var cleanup = recordedCleanup[index];
            if (cleanup.Sequence != index + 1L ||
                !MatchesDigest(ReadArchive(connection, transaction, visitId, cleanup.Sequence), cleanup.Digest))
                throw new InvalidDataException("A cleanup record does not match its verified archive.");
        }

        command.CommandText = """
            INSERT INTO UsbVisitClosures (VisitId, ClosedAt) VALUES (@visit, @time);
            INSERT INTO UsbVisitClosureActors (VisitId, SessionName) VALUES (@visit, @actor);
            """;
        command.Parameters.AddWithValue("@actor", _session.Name);
        command.Parameters.AddWithValue("@time", now.ToString("O"));
        command.ExecuteNonQuery();
        transaction.Commit();
    }

    internal ClosedUsbMetadata? ReadClosedMetadata(string volumePath)
    {
        _session.ConfirmMediaAccess();
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT v.VisitId, v.IssuePayload, v.IssueSignature, v.LastSequence,
                cleanup.VisitId, cleanup.CompletedAt,
                EXISTS (SELECT 1 FROM UsbExpiredEmptyClosures expired WHERE expired.VisitId = v.VisitId)
            FROM UsbVisits v
            JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
            JOIN UsbVisitClosures c ON c.VisitId = v.VisitId
            LEFT JOIN UsbClosedMetadataCleanup cleanup ON cleanup.VisitId = v.VisitId
            WHERE r.VolumePath = @volume AND r.Status = 'Active'
              AND NOT EXISTS (
                SELECT 1 FROM UsbVisits latest LEFT JOIN UsbVisitClosures closed ON closed.VisitId = latest.VisitId
                WHERE latest.MediaId = v.MediaId AND closed.VisitId IS NULL)
            ORDER BY v.IssueSequence DESC LIMIT 1
            """;
        command.Parameters.AddWithValue("@volume", volumePath);
        Guid visit;
        long count;
        bool started, completed, expiredEmpty;
        var expected = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        using (var reader = command.ExecuteReader())
        {
            if (!reader.Read()) return null;
            visit = Guid.ParseExact(reader.GetString(0), "N");
            expected.Add(Path.Combine("verification", "manifest.json"), reader.GetFieldValue<byte[]>(1));
            expected.Add(Path.Combine("verification", "manifest.sig"), reader.GetFieldValue<byte[]>(2));
            count = reader.GetInt64(3);
            started = !reader.IsDBNull(4);
            completed = !reader.IsDBNull(5);
            expiredEmpty = reader.GetBoolean(6);
        }

        command.CommandText = """
            SELECT r.Sequence, r.ScanId, r.Payload, r.Signature, c.SourceDigest
            FROM UsbVisitReceipts r JOIN UsbVisitCleanup c ON c.VisitId = r.VisitId AND c.Sequence = r.Sequence
            WHERE r.VisitId = @visit ORDER BY r.Sequence
            """;
        command.Parameters.AddWithValue("@visit", visit.ToString("N"));
        var cleanup = new List<(long Sequence, string Digest)>();
        using (var reader = command.ExecuteReader())
        {
            while (reader.Read())
            {
                cleanup.Add((reader.GetInt64(0), reader.GetString(4)));
                string scanId = Guid.Parse(reader.GetString(1)).ToString("N");
                expected.Add(Path.Combine("results", scanId + ".receipt.json"), reader.GetFieldValue<byte[]>(2));
                expected.Add(Path.Combine("results", scanId + ".receipt.sig"), reader.GetFieldValue<byte[]>(3));
            }
        }
        if ((count < 1 && !expiredEmpty) || (expiredEmpty && count != 0) || cleanup.Count != count)
            throw new InvalidDataException("Closed visit receipt history is incomplete.");
        for (int i = 0; i < cleanup.Count; i++)
        {
            var entry = cleanup[i];
            if (entry.Sequence != i + 1 || !MatchesDigest(ReadArchive(connection, transaction, visit, entry.Sequence), entry.Digest))
                throw new InvalidDataException("Closed visit archive does not match its recorded cleanup.");
        }
        transaction.Commit();
        return new(visit, expected, started, completed);
    }

    internal void RecordClosedMetadataCleanup(string volumePath, Guid visitId, bool completed)
    {
        _session.ConfirmMediaAccess();
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = completed
            ? """
              UPDATE UsbClosedMetadataCleanup SET CompletedBy = @actor, CompletedAt = @now
              WHERE VisitId = @visit AND CompletedAt IS NULL
                AND EXISTS (SELECT 1 FROM UsbVisits v JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
                    WHERE v.VisitId = @visit AND r.VolumePath = @volume AND r.Status = 'Active'
                      AND NOT EXISTS (SELECT 1 FROM UsbVisits x LEFT JOIN UsbVisitClosures c ON c.VisitId = x.VisitId
                          WHERE x.MediaId = v.MediaId AND c.VisitId IS NULL))
              """
            : """
              INSERT INTO UsbClosedMetadataCleanup (VisitId, StartedBy, StartedAt)
              SELECT v.VisitId, @actor, @now FROM UsbVisits v
              JOIN UsbVisitClosures c ON c.VisitId = v.VisitId JOIN UsbEligibleRegistrations r ON r.Id = v.MediaId
              WHERE v.VisitId = @visit AND r.VolumePath = @volume AND r.Status = 'Active'
                AND NOT EXISTS (SELECT 1 FROM UsbVisits x LEFT JOIN UsbVisitClosures closed ON closed.VisitId = x.VisitId
                    WHERE x.MediaId = v.MediaId AND closed.VisitId IS NULL)
              ON CONFLICT(VisitId) DO NOTHING
              """;
        command.Parameters.AddWithValue("@actor", _session.Name);
        command.Parameters.AddWithValue("@now", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        command.Parameters.AddWithValue("@volume", volumePath);
        if (command.ExecuteNonQuery() != 1)
            throw new InvalidDataException("Closed visit cleanup state changed. Review the USB again.");
    }

    private static byte[] ReadArchive(SqliteConnection connection, SqliteTransaction? transaction,
        Guid visitId, long sequence)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT SourceDigest, EncryptedResult FROM UsbEvidenceArchive
            WHERE VisitId = @visit AND Sequence = @sequence AND length(EncryptedResult) <= @maximum
            """;
        command.Parameters.AddWithValue("@visit", visitId.ToString("N"));
        command.Parameters.AddWithValue("@sequence", sequence);
        command.Parameters.AddWithValue("@maximum", MaximumArchiveBytes);
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            throw new InvalidDataException("The verified evidence archive is missing or exceeds the size limit.");

        byte[] encrypted = reader.GetFieldValue<byte[]>(1);
        if (!MatchesDigest(encrypted, reader.GetString(0)))
            throw new InvalidDataException("Archived evidence failed its stored integrity check.");

        return encrypted;
    }

    private static bool MatchesDigest(byte[] encrypted, string digest) =>
        string.Equals(Convert.ToHexString(SHA256.HashData(encrypted)), digest, StringComparison.OrdinalIgnoreCase);

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        try
        {
            connection.Open();
            using var durability = connection.CreateCommand();
            durability.CommandText = "PRAGMA synchronous = FULL";
            durability.ExecuteNonQuery();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }
}
