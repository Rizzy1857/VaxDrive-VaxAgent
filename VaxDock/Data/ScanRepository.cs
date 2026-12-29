using System;
using System.IO;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using VaxDrive.Models;

namespace VaxDrive.VaxDock.Data;

public sealed class ScanRepository
{
    public void Upsert(
        ScanResult scan,
        string rawJson,
        int evidenceSchemaVersion,
        string envelopeTrust,
        string sourceContentHash,
        string sourceFilename)
    {
        SqliteConnection conn = DatabaseBootstrap.GetConnection();
        using SqliteTransaction transaction = conn.BeginTransaction();
        UpsertWithinTransaction(conn, transaction, scan, rawJson, evidenceSchemaVersion, envelopeTrust,
            sourceContentHash, sourceFilename);
        transaction.Commit();
    }

    internal const string ReceiptVerifiedTrust = "vax2-signed-workstation";

    internal static void UpsertWithinTransaction(SqliteConnection conn, SqliteTransaction transaction,
        ScanResult scan, string rawJson, int evidenceSchemaVersion, string envelopeTrust, string sourceContentHash,
        string sourceFilename)
    {
        using (var existing = conn.CreateCommand())
        {
            existing.Transaction = transaction;
            existing.CommandText = "SELECT SourceContentHash FROM Scans WHERE ScanId = @scanId";
            existing.Parameters.AddWithValue("@scanId", scan.ScanId);
            object? storedHash = existing.ExecuteScalar();
            if (storedHash is not null)
            {
                if (storedHash is not string hash || !string.Equals(hash, sourceContentHash, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("A different payload already uses this scan_id.");

                if (envelopeTrust == ReceiptVerifiedTrust)
                {
                    existing.CommandText = "UPDATE Scans SET EnvelopeTrust = @trust, RawJson = '' WHERE ScanId = @scanId";
                    existing.Parameters.AddWithValue("@trust", envelopeTrust);
                    existing.ExecuteNonQuery();
                    IndexSoftwareNames(conn, transaction, scan);
                }

                return;
            }
        }

        // Insert Device if not exists
        using (SqliteCommand cmdDev = conn.CreateCommand())
        {
            cmdDev.Transaction = transaction;
            cmdDev.CommandText = @"
                INSERT INTO Devices (Id, LastSeen, OsVersion)
                VALUES (@id, @lastSeen, @osVersion)
                ON CONFLICT(Id) DO UPDATE SET
                    LastSeen = excluded.LastSeen,
                    OsVersion = excluded.OsVersion
                WHERE julianday(excluded.LastSeen) > julianday(Devices.LastSeen);";
            cmdDev.Parameters.AddWithValue("@id", scan.DeviceFingerprint);
            cmdDev.Parameters.AddWithValue("@lastSeen", scan.Timestamp.ToString("O"));
            cmdDev.Parameters.AddWithValue("@osVersion", scan.Os ?? (object)DBNull.Value);
            cmdDev.ExecuteNonQuery();
        }

        // Insert Scan
        using (SqliteCommand cmdScan = conn.CreateCommand())
        {
            cmdScan.Transaction = transaction;
            cmdScan.CommandText = @"
                INSERT INTO Scans (ScanId, DeviceId, Timestamp, PatchLevel, RawJson, IngestedAt, Completeness, DefinitionsPackGenerated,
                                   EvidenceSchemaVersion, EnvelopeTrust, SourceContentHash, SourceFilename)
                VALUES (@scanId, @deviceId, @timestamp, @patchLevel, @rawJson, @ingestedAt, @completeness, @defGenerated,
                        @schemaVersion, @envelopeTrust, @sourceHash, @sourceFilename);";
            cmdScan.Parameters.AddWithValue("@scanId", scan.ScanId);
            cmdScan.Parameters.AddWithValue("@deviceId", scan.DeviceFingerprint);
            cmdScan.Parameters.AddWithValue("@timestamp", scan.Timestamp.ToString("O"));
            cmdScan.Parameters.AddWithValue("@patchLevel", scan.PatchLevel ?? (object)DBNull.Value);
            cmdScan.Parameters.AddWithValue("@rawJson", rawJson);
            cmdScan.Parameters.AddWithValue("@ingestedAt", DateTime.UtcNow.ToString("O"));
            cmdScan.Parameters.AddWithValue("@completeness", scan.ScanCompleteness ?? "Unknown");
            cmdScan.Parameters.AddWithValue("@defGenerated", scan.DefinitionsPackGenerated ?? (object)DBNull.Value);
            cmdScan.Parameters.AddWithValue("@schemaVersion", evidenceSchemaVersion);
            cmdScan.Parameters.AddWithValue("@envelopeTrust", envelopeTrust);
            cmdScan.Parameters.AddWithValue("@sourceHash", sourceContentHash);
            cmdScan.Parameters.AddWithValue("@sourceFilename", sourceFilename);

            cmdScan.ExecuteNonQuery();
        }

        if (envelopeTrust == ReceiptVerifiedTrust)
            IndexSoftwareNames(conn, transaction, scan);

        // Insert Findings
        if (scan.Findings != null)
        {
            foreach (Finding f in scan.Findings)
            {
                using SqliteCommand cmdFind = conn.CreateCommand();
                cmdFind.Transaction = transaction;
                cmdFind.CommandText = @"
                    INSERT INTO Findings (ScanId, DeviceId, CveId, Severity, Component, Status, RemediationId, DefinitionsPackVersion)
                    VALUES (@scanId, @deviceId, @cveId, @severity, @component, @status, @remId, @defPackVersion);";
                cmdFind.Parameters.AddWithValue("@scanId", scan.ScanId);
                cmdFind.Parameters.AddWithValue("@deviceId", scan.DeviceFingerprint);
                cmdFind.Parameters.AddWithValue("@cveId", f.Id);
                cmdFind.Parameters.AddWithValue("@severity", f.Severity);
                cmdFind.Parameters.AddWithValue("@component", f.Component);
                cmdFind.Parameters.AddWithValue("@status", f.Status);
                cmdFind.Parameters.AddWithValue("@remId", f.RemediationId ?? (object)DBNull.Value);
                cmdFind.Parameters.AddWithValue("@defPackVersion", scan.DefinitionsPackVersion);
                cmdFind.ExecuteNonQuery();
            }
        }

        // Insert PlcNeighbors
        if (scan.PlcNeighbors != null)
        {
            foreach (PlcNeighbor plc in scan.PlcNeighbors)
            {
                using SqliteCommand cmdPlc = conn.CreateCommand();
                cmdPlc.Transaction = transaction;
                cmdPlc.CommandText = @"
                    INSERT INTO PlcNeighbors (ScanId, Ip, Banner)
                    VALUES (@scanId, @ip, @banner);";
                cmdPlc.Parameters.AddWithValue("@scanId", scan.ScanId);
                cmdPlc.Parameters.AddWithValue("@ip", plc.Ip);
                cmdPlc.Parameters.AddWithValue("@banner", plc.Banner ?? (object)DBNull.Value);
                cmdPlc.ExecuteNonQuery();
            }
        }

        // Insert UsbAnomalies
        if (scan.UsbAnomalies != null)
        {
            foreach (string usb in scan.UsbAnomalies)
            {
                using SqliteCommand cmdUsb = conn.CreateCommand();
                cmdUsb.Transaction = transaction;
                cmdUsb.CommandText = @"
                    INSERT INTO UsbAnomalies (ScanId, DeviceId, Description)
                    VALUES (@scanId, @deviceId, @desc);";
                cmdUsb.Parameters.AddWithValue("@scanId", scan.ScanId);
                cmdUsb.Parameters.AddWithValue("@deviceId", scan.DeviceFingerprint);
                cmdUsb.Parameters.AddWithValue("@desc", usb);
                cmdUsb.ExecuteNonQuery();
            }
        }

        // Insert ScanHealthErrors
        if (scan.CheckErrors != null)
        {
            foreach (var kvp in scan.CheckErrors)
            {
                using SqliteCommand cmdErr = conn.CreateCommand();
                cmdErr.Transaction = transaction;
                cmdErr.CommandText = @"
                    INSERT INTO ScanHealthErrors (ScanId, Module, ErrorMessage, Timestamp)
                    VALUES (@scanId, @module, @errMsg, @timestamp);";
                cmdErr.Parameters.AddWithValue("@scanId", scan.ScanId);
                cmdErr.Parameters.AddWithValue("@module", kvp.Key);
                cmdErr.Parameters.AddWithValue("@errMsg", kvp.Value);
                cmdErr.Parameters.AddWithValue("@timestamp", scan.Timestamp.ToString("O"));
                cmdErr.ExecuteNonQuery();
            }
        }
        using var audit = conn.CreateCommand();
        audit.Transaction = transaction;
        audit.CommandText = """
            INSERT INTO DockAuditEvents (EventId, EventVersion, EventType, ScanId, OccurredAt, OriginTrust)
            VALUES (@event, 1, 'evidence.imported', @scan, @time, @trust);
            INSERT INTO DockAuditOutbox (EventId, QueuedAt) VALUES (@event, @time);
            """;
        audit.Parameters.AddWithValue("@event", Guid.NewGuid().ToString("N"));
        audit.Parameters.AddWithValue("@scan", scan.ScanId);
        audit.Parameters.AddWithValue("@time", DateTimeOffset.UtcNow.ToString("O"));
        audit.Parameters.AddWithValue("@trust", envelopeTrust);
        audit.ExecuteNonQuery();
    }

    public System.Collections.Generic.IReadOnlyList<ScanSummary> GetScanHistory(string deviceId)
    {
        SqliteConnection conn = DatabaseBootstrap.GetConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = @"
            SELECT s.ScanId, s.Timestamp,
                   COUNT(CASE WHEN f.Severity COLLATE NOCASE = 'CRITICAL' AND f.ResolvedAt IS NULL AND (f.Suppressed = 0 OR (f.IgnoredUntil IS NOT NULL AND COALESCE(julianday(f.IgnoredUntil), 0) <= julianday('now'))) THEN 1 END) AS CriticalCount,
                   COUNT(CASE WHEN f.Severity COLLATE NOCASE = 'HIGH' AND f.ResolvedAt IS NULL AND (f.Suppressed = 0 OR (f.IgnoredUntil IS NOT NULL AND COALESCE(julianday(f.IgnoredUntil), 0) <= julianday('now'))) THEN 1 END) AS HighCount,
                   COUNT(CASE WHEN f.Severity COLLATE NOCASE = 'MEDIUM' AND f.ResolvedAt IS NULL AND (f.Suppressed = 0 OR (f.IgnoredUntil IS NOT NULL AND COALESCE(julianday(f.IgnoredUntil), 0) <= julianday('now'))) THEN 1 END) AS MediumCount,
                   COUNT(CASE WHEN f.Severity COLLATE NOCASE = 'LOW' AND f.ResolvedAt IS NULL AND (f.Suppressed = 0 OR (f.IgnoredUntil IS NOT NULL AND COALESCE(julianday(f.IgnoredUntil), 0) <= julianday('now'))) THEN 1 END) AS LowCount,
                   COUNT(CASE WHEN f.ResolvedAt IS NOT NULL THEN 1 END) AS ResolvedCount,
                   d.AssetCriticality,
                   s.Completeness,
                   s.DefinitionsPackGenerated,
                   s.EnvelopeTrust
            FROM Scans s
            JOIN Devices d ON d.Id = s.DeviceId
            LEFT JOIN Findings f ON f.ScanId = s.ScanId
            WHERE s.DeviceId = @deviceId
            GROUP BY s.ScanId, s.Timestamp, d.AssetCriticality, s.Completeness, s.DefinitionsPackGenerated, s.EnvelopeTrust
            ORDER BY julianday(s.Timestamp) ASC, s.ScanId ASC";
        cmd.Parameters.AddWithValue("@deviceId", deviceId);

        var results = new System.Collections.Generic.List<ScanSummary>();
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            int crit = reader.GetInt32(2);
            int high = reader.GetInt32(3);
            int med = reader.GetInt32(4);
            int low = reader.GetInt32(5);
            string criticality = reader.GetString(7);

            double mult = criticality switch
            {
                "CRITICAL" => 2.5,
                "HIGH" => 2.0,
                "MEDIUM" => 1.5,
                "LOW" => 1.0,
                _ => 1.0
            };

            double rawScore = (crit * 10 + high * 7 + med * 4 + low * 1) * mult;
            int riskScore = Math.Min(100, (int)Math.Round(rawScore));

            results.Add(new ScanSummary
            {
                ScanId = reader.GetString(0),
                Timestamp = reader.GetString(1),
                CriticalCount = crit,
                OpenFindingCount = crit + high + med + low,
                ResolvedCount = reader.GetInt32(6),
                RiskScore = riskScore,
                Completeness = reader.IsDBNull(8) ? "Unknown" : reader.GetString(8),
                DefinitionsPackGenerated = reader.IsDBNull(9) ? "" : reader.GetString(9),
                EnvelopeTrust = reader.GetString(10)
            });
        }
        return results;
    }
    private static void IndexSoftwareNames(SqliteConnection conn, SqliteTransaction transaction, ScanResult scan)
    {
        using var command = conn.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "INSERT OR IGNORE INTO VerifiedSoftwareNames (ScanId, DisplayName) VALUES (@scan, @name)";
        command.Parameters.AddWithValue("@scan", scan.ScanId);
        var name = command.Parameters.Add("@name", SqliteType.Text);
        foreach (string displayName in scan.InstalledSoftware.Select(software => software.DisplayName)
                     .Where(value => !string.IsNullOrWhiteSpace(value)).Distinct(StringComparer.Ordinal))
        {
            name.Value = displayName.Trim();
            command.ExecuteNonQuery();
        }
    }

    internal static string[] ReadVerifiedSoftwareNames()
    {
        using var command = DatabaseBootstrap.GetConnection().CreateCommand();
        command.CommandText = """
            WITH Latest AS (
                SELECT ScanId, ROW_NUMBER() OVER (
                    PARTITION BY DeviceId ORDER BY julianday(Timestamp) DESC, ScanId DESC
                ) AS Position
                FROM Scans WHERE EnvelopeTrust = @trust AND Quarantined = 0
            )
            SELECT DISTINCT DisplayName FROM VerifiedSoftwareNames
            JOIN Latest USING (ScanId) WHERE Position = 1
            ORDER BY DisplayName
            """;
        command.Parameters.AddWithValue("@trust", ReceiptVerifiedTrust);
        using var reader = command.ExecuteReader();
        var names = new List<string>();
        while (reader.Read()) names.Add(reader.GetString(0));
        return names.ToArray();
    }
}

public sealed class ScanSummary
{
    public string ScanId { get; init; } = "";
    public string Timestamp { get; init; } = "";
    public int CriticalCount { get; init; }
    public int OpenFindingCount { get; init; }
    public int ResolvedCount { get; init; }
    public int RiskScore { get; init; }
    public string Completeness { get; init; } = "Unknown";
    public string EnvelopeTrust { get; init; } = "legacy-unknown";
    public string DefinitionsPackGenerated { get; init; } = "";

}
