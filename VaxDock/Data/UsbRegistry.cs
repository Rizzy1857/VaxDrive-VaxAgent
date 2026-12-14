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
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id, VolumePath, Label, EnrolledAt, Status, Reason FROM UsbRegistrations ORDER BY EnrolledAt DESC";
        using var reader = command.ExecuteReader();
        var registrations = new List<UsbRegistration>();
        while (reader.Read())
            registrations.Add(new(reader.GetString(0), reader.GetString(1), reader.GetString(2),
                reader.GetString(3), reader.GetString(4), reader.IsDBNull(5) ? null : reader.GetString(5)));
        return registrations;
    }

    public string? StatusFor(string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Status FROM UsbRegistrations WHERE VolumePath = @volume";
        command.Parameters.AddWithValue("@volume", volumePath);
        return command.ExecuteScalar() as string;
    }

    internal Guid ActiveMediaId(string volumePath)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id FROM UsbRegistrations WHERE VolumePath = @volume AND Status = 'Active'";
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
