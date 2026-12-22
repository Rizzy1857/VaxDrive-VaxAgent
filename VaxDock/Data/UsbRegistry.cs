using Microsoft.Data.Sqlite;

using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Data;

internal sealed record UsbRegistration(string Id, string VolumePath, string Label, string EnrolledAt,
    string Status, string? Reason);

internal sealed class UsbRegistry
{
    private readonly string _connectionString;

    private readonly DockSession _session;

    public UsbRegistry(string databasePath, DockSession session)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _connectionString = new SqliteConnectionStringBuilder { DataSource = databasePath, ForeignKeys = true }.ToString();
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS UsbRegistrations (
                Id TEXT PRIMARY KEY NOT NULL,
                VolumePath TEXT NOT NULL COLLATE NOCASE UNIQUE,
                Label TEXT NOT NULL,
                EnrolledAt TEXT NOT NULL,
                Status TEXT NOT NULL CHECK (Status IN ('Active', 'Lost', 'Revoked')),
                Reason TEXT
            );
            CREATE TABLE IF NOT EXISTS UsbScanHolds (
                Id INTEGER PRIMARY KEY,
                VolumePath TEXT NOT NULL COLLATE NOCASE,
                Report TEXT NOT NULL,
                DetectedAt TEXT NOT NULL,
                ReleasedAt TEXT,
                ReleasedBy TEXT,
                Review TEXT
            );
            CREATE INDEX IF NOT EXISTS UsbScanHoldsVolume ON UsbScanHolds(VolumePath, ReleasedAt);
            CREATE VIEW IF NOT EXISTS UsbEligibleRegistrations AS
                SELECT r.* FROM UsbRegistrations r WHERE NOT EXISTS
                    (SELECT 1 FROM UsbScanHolds h WHERE h.VolumePath = r.VolumePath AND h.ReleasedAt IS NULL);
            CREATE TABLE IF NOT EXISTS UsbIsolationVault (
                Id INTEGER PRIMARY KEY,
                HoldId INTEGER NOT NULL REFERENCES UsbScanHolds(Id),
                RelativePath TEXT NOT NULL,
                Sha256 TEXT NOT NULL,
                ProtectedBytes BLOB NOT NULL,
                ArchivedAt TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS UsbRegistrationHistory (
                EventId INTEGER PRIMARY KEY,
                MediaId TEXT NOT NULL REFERENCES UsbRegistrations(Id),
                OccurredAt TEXT NOT NULL,
                Status TEXT NOT NULL,
                Reason TEXT
            );
            """;
        command.ExecuteNonQuery();
        command.CommandText = "SELECT COUNT(*) FROM pragma_table_info('UsbRegistrationHistory') WHERE name = 'AccountName' COLLATE NOCASE";
        if (Convert.ToInt64(command.ExecuteScalar()) == 0)
        {
            command.CommandText = "ALTER TABLE UsbRegistrationHistory ADD COLUMN AccountName TEXT";
            command.ExecuteNonQuery();
        }
        transaction.Commit();
    }

    public IReadOnlyList<UsbRegistration> List()
    {
        if (!_session.Allows(DockPermission.ManageRegistration))
            throw new UnauthorizedAccessException("USB registration history requires administrator access.");
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT Id, VolumePath, Label, EnrolledAt,
                CASE WHEN Status='Active' AND EXISTS (
                    SELECT 1 FROM UsbScanHolds h WHERE h.VolumePath=r.VolumePath AND ReleasedAt IS NULL
                ) THEN 'Quarantined' ELSE Status END, Reason
            FROM UsbRegistrations r ORDER BY EnrolledAt DESC
            """;
        using var reader = command.ExecuteReader();
        var registrations = new List<UsbRegistration>();
        while (reader.Read())
            registrations.Add(new(reader.GetString(0), reader.GetString(1), reader.GetString(2),
                reader.GetString(3), reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetString(5)));
        return registrations;
    }

    internal void Hold(DockMedia media, string report)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO UsbScanHolds (VolumePath, Report, DetectedAt) VALUES (@volume,@report,@time)";
        command.Parameters.AddWithValue("@volume", media.VolumePath);
        command.Parameters.AddWithValue("@report", report);
        command.Parameters.AddWithValue("@time", DateTimeOffset.UtcNow.ToString("O"));
        command.ExecuteNonQuery();
    }

    internal void ArchiveDetection(DockMedia media, string report, string relative, byte[] data)
    {
        ArchiveProtected(media, report, relative, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)),
            ClamIsolation.Protect(relative, data));
    }

    internal void ArchiveProtected(DockMedia media, string report, string relative, string digest, byte[] payload)
    {
        _session.ConfirmMediaAccess();
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA synchronous=FULL;
            INSERT INTO UsbIsolationVault(HoldId,RelativePath,Sha256,ProtectedBytes,ArchivedAt)
            SELECT Id,@path,@digest,@payload,@now FROM UsbScanHolds
            WHERE VolumePath=@volume AND Report=@report AND ReleasedAt IS NULL
              AND Id=(SELECT MAX(Id) FROM UsbScanHolds WHERE VolumePath=@volume)
              AND EXISTS (SELECT 1 FROM UsbRegistrations WHERE VolumePath=@volume AND Status='Active')
            RETURNING Id
            """;
        command.Parameters.AddWithValue("@volume", media.VolumePath);
        command.Parameters.AddWithValue("@report", report);
        command.Parameters.AddWithValue("@path", relative);
        command.Parameters.AddWithValue("@digest", digest);
        command.Parameters.AddWithValue("@payload", payload);
        command.Parameters.AddWithValue("@now", DateTimeOffset.UtcNow.ToString("O"));
        if (command.ExecuteScalar() is not long id)
            throw new System.IO.IOException("Active registration and matching hold required.");
        command.Parameters.Clear();
        command.CommandText = "SELECT ProtectedBytes FROM UsbIsolationVault WHERE Id=@id";
        command.Parameters.AddWithValue("@id", id);
        if (command.ExecuteScalar() is not byte[] saved || !payload.AsSpan().SequenceEqual(saved))
            throw new System.IO.IOException("Isolation archive verification failed.");
    }

    internal void RecordIsolation(DockMedia media, string report, string outcome)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE UsbScanHolds SET Report = Report || char(10) || @outcome
            WHERE VolumePath=@volume AND ReleasedAt IS NULL AND Report=@report
            AND Id=(SELECT MAX(Id) FROM UsbScanHolds WHERE VolumePath=@volume)
            """;
        command.Parameters.AddWithValue("@volume", media.VolumePath);
        command.Parameters.AddWithValue("@report", report);
        command.Parameters.AddWithValue("@outcome", outcome);
        if (command.ExecuteNonQuery() != 1)
            throw new System.IO.IOException("USB hold changed. Verify isolation in Defender before release.");
    }

    internal (long Id, string Report)? CurrentHold(string volume)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id, Report FROM UsbScanHolds WHERE VolumePath=@volume AND ReleasedAt IS NULL ORDER BY Id DESC LIMIT 1";
        command.Parameters.AddWithValue("@volume", volume);
        using var reader = command.ExecuteReader();
        return reader.Read() ? (reader.GetInt64(0), reader.GetString(1)) : null;
    }

    internal void ReleaseReviewedHold(string volume, long id, string review)
    {
        _session.ConfirmRegistrationAccess();
        if (string.IsNullOrWhiteSpace(review) || review.Length > 500)
            throw new ArgumentException("Enter a review reason (up to 500 characters).");
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE UsbScanHolds SET ReleasedAt=@time, ReleasedBy=@actor, Review=@review
            WHERE VolumePath=@volume AND ReleasedAt IS NULL AND Id<=@id
              AND EXISTS (SELECT 1 FROM UsbRegistrations WHERE VolumePath=@volume AND Status='Active')
            """;
        command.Parameters.AddWithValue("@volume", volume);
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@time", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("@actor", _session.Name);
        command.Parameters.AddWithValue("@review", review);
        if (command.ExecuteNonQuery() == 0)
            throw new System.IO.IOException("Registration or hold changed. Review again.");
    }

    public string? StatusFor(string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Status FROM UsbRegistrations WHERE VolumePath = @volume";
        command.Parameters.AddWithValue("@volume", volumePath);
        string? status = command.ExecuteScalar() as string;
        return status == "Active" && CurrentHold(volumePath) != null ? "Quarantined" : status;
    }

    internal Guid ActiveMediaId(string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id FROM UsbRegistrations WHERE VolumePath = @volume AND Status = 'Active' AND NOT EXISTS (SELECT 1 FROM UsbScanHolds WHERE VolumePath=@volume AND ReleasedAt IS NULL)";
        command.Parameters.AddWithValue("@volume", volumePath);
        if (!Guid.TryParseExact(command.ExecuteScalar() as string, "N", out var id) || id == Guid.Empty)
            throw new System.IO.InvalidDataException("No active USB registration matches this volume.");
        return id;
    }

    public bool Enroll(string volumePath, string label)
    {
        _session.ConfirmRegistrationAccess();
        label = label.Trim();
        if (label.Length is < 1 or > 100)
            throw new ArgumentException("Enter an asset label between 1 and 100 characters.");

        string id = Guid.NewGuid().ToString("N");
        string timestamp = DateTimeOffset.UtcNow.ToString("O");
        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO UsbRegistrations (Id, VolumePath, Label, EnrolledAt, Status)
            VALUES (@id, @volume, @label, @time, 'Active')
            ON CONFLICT(VolumePath) DO NOTHING
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@volume", volumePath);
        command.Parameters.AddWithValue("@label", label);
        command.Parameters.AddWithValue("@time", timestamp);
        if (command.ExecuteNonQuery() == 0)
            return false;

        AddHistory(connection, transaction, id, timestamp, "Active", null);
        transaction.Commit();
        return true;
    }

    public bool Retire(string id, string status, string reason)
    {
        _session.ConfirmRegistrationAccess();
        reason = reason.Trim();
        if (status is not ("Lost" or "Revoked") || reason.Length is < 1 or > 500)
            throw new ArgumentException("Enter a reason between 1 and 500 characters.");

        using var connection = Open();
        using var transaction = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            UPDATE UsbRegistrations SET Status = @status, Reason = @reason
            WHERE Id = @id AND (Status = 'Active' OR (Status = 'Lost' AND @status = 'Revoked'))
            """;
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@status", status);
        command.Parameters.AddWithValue("@reason", reason);
        if (command.ExecuteNonQuery() == 0)
            return false;

        AddHistory(connection, transaction, id, DateTimeOffset.UtcNow.ToString("O"), status, reason);
        transaction.Commit();
        return true;
    }

    private void AddHistory(SqliteConnection connection, SqliteTransaction transaction, string id,
        string timestamp, string status, string? reason)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO UsbRegistrationHistory (MediaId, OccurredAt, Status, Reason, AccountName)
            VALUES (@id, @time, @status, @reason, @actor)
            """;
        command.Parameters.AddWithValue("@actor", _session.Name);
        command.Parameters.AddWithValue("@id", id);
        command.Parameters.AddWithValue("@time", timestamp);
        command.Parameters.AddWithValue("@status", status);
        command.Parameters.AddWithValue("@reason", (object?)reason ?? DBNull.Value);
        command.ExecuteNonQuery();
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        try
        {
            connection.Open();
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }
}
