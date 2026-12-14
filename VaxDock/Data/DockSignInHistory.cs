using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Data;

internal sealed record DockSignInEntry(string AccountName, string ConfirmedAtUtc, string? EndedAtUtc, string? EndReason);

internal static class DockSignInHistory
{
    internal static long? Record(DockSession session)
    {
        if (!session.Managed)
            return null;

        using var command = DatabaseBootstrap.GetConnection().CreateCommand();
        command.CommandText = """
            INSERT INTO DockSignIns (AccountName, ConfirmedAtUtc) VALUES (@account, @time)
            RETURNING Id
            """;
        command.Parameters.AddWithValue("@account", session.Name);
        command.Parameters.AddWithValue("@time", DateTimeOffset.UtcNow.ToString("O"));
        return (long)command.ExecuteScalar()!;
    }

    internal static void RecordClosure(long signInId, string reason)
    {
        using var command = DatabaseBootstrap.GetConnection().CreateCommand();
        command.CommandText = """
            INSERT INTO DockSignInClosures (SignInId, EndedAtUtc, Reason)
            VALUES (@id, @time, @reason)
            ON CONFLICT(SignInId) DO NOTHING
            """;
        command.Parameters.AddWithValue("@id", signInId);
        command.Parameters.AddWithValue("@time", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("@reason", reason);
        command.ExecuteNonQuery();
    }

    internal static IReadOnlyList<DockSignInEntry> ReadRecent(DockSession session)
    {
        if (!session.Managed || !session.Allows(DockPermission.ViewSignInHistory))
            throw new UnauthorizedAccessException("Your Dock role cannot view sign-in history.");

        using var command = DatabaseBootstrap.GetConnection().CreateCommand();
        command.CommandText = """
            SELECT s.AccountName, s.ConfirmedAtUtc, c.EndedAtUtc, c.Reason
            FROM DockSignIns s LEFT JOIN DockSignInClosures c ON c.SignInId = s.Id
            ORDER BY s.Id DESC LIMIT 100
            """;
        using var reader = command.ExecuteReader();
        var entries = new List<DockSignInEntry>();
        while (reader.Read())
            entries.Add(new(reader.GetString(0), reader.GetString(1),
                reader.IsDBNull(2) ? null : reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3)));
        return entries;
    }
}
