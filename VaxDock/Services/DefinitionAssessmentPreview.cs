using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Services;

internal static class DefinitionAssessmentPreview
{
    private const int MaximumDevices = 50;
    private const int MaximumArchiveBytes = Vax2Envelope.MaximumPlaintextBytes + 76 + 16 + ushort.MaxValue;
    private const long MaximumComparisons = 10_000_000;

    internal sealed record Difference(int Added, int Removed, int Unchanged, int UnsupportedBefore,
        int UnsupportedAfter, string[] AddedIds, string[] RemovedIds);
    internal sealed record Summary(int Available, int Examined, int Unavailable, int Added,
        int Removed, int Unchanged, int UnsupportedBefore, int UnsupportedAfter,
        int OtherRules, Dictionary<string, int> AddedByCve, Dictionary<string, int> RemovedByCve);

    internal static Difference Compare(IReadOnlyList<SoftwareEntry> inventory, IEnumerable<SoftwareCveRule> previous,
        IEnumerable<SoftwareCveRule> proposed)
    {
        var before = Evaluate(inventory, previous);
        var after = Evaluate(inventory, proposed);
        var added = after.Findings.Except(before.Findings).ToArray();
        var removed = before.Findings.Except(after.Findings).ToArray();
        return new(added.Length, removed.Length, before.Findings.Intersect(after.Findings).Count(),
            before.Unsupported, after.Unsupported, added.Select(item => item.Id).Distinct().ToArray(),
            removed.Select(item => item.Id).Distinct().ToArray());
    }

    private static (HashSet<(string Id, string Component)> Findings, int Unsupported) Evaluate(
        IReadOnlyList<SoftwareEntry> inventory, IEnumerable<SoftwareCveRule> rules)
    {
        var findings = new HashSet<(string Id, string Component)>();
        int unsupported = 0;
        foreach (var rule in rules.Where(IsSoftwareRule))
        {
            foreach (var entry in inventory)
            {
                var status = SoftwareRuleMatcher.Evaluate(rule.Match, entry);
                if (status == SoftwareRuleMatch.UnsupportedVersion) unsupported++;
                if (status != SoftwareRuleMatch.Match) continue;
                findings.Add((rule.Id, entry.DisplayName));
                // The collector records the first matching installed entry for each rule.
                break;
            }
        }
        return (findings, unsupported);
    }

    private static bool IsSoftwareRule(SoftwareCveRule rule) =>
        rule.Match.Type.Equals("installed_software", StringComparison.OrdinalIgnoreCase);

    internal static Summary Run(string databasePath, IReadOnlyList<SoftwareCveRule> previous,
        IReadOnlyList<SoftwareCveRule> proposed, Func<Guid, Vax2RecipientKey> resolveRecipient, CancellationToken token)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false
        }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            WITH Ranked AS (
                SELECT ScanId, DeviceId, SourceContentHash, Timestamp,
                    ROW_NUMBER() OVER (PARTITION BY DeviceId ORDER BY julianday(Timestamp) DESC, ScanId DESC) AS Position
                FROM Scans WHERE EnvelopeTrust = @trust AND Quarantined = 0
            ), Latest AS (
                SELECT *, COUNT(*) OVER () AS Total FROM Ranked WHERE Position = 1
            )
            SELECT s.ScanId, s.DeviceId, s.SourceContentHash, a.SourceDigest,
                CASE WHEN length(a.EncryptedResult) <= @maximum THEN a.EncryptedResult ELSE NULL END,
                s.Total
            FROM Latest s
            LEFT JOIN UsbVisitReceipts r ON r.ScanId = lower(replace(s.ScanId, '-', ''))
            LEFT JOIN UsbEvidenceArchive a ON a.VisitId = r.VisitId AND a.Sequence = r.Sequence
            ORDER BY julianday(s.Timestamp) DESC, s.ScanId DESC
            LIMIT @limit
            """;
        command.Parameters.AddWithValue("@trust", ScanRepository.ReceiptVerifiedTrust);
        command.Parameters.AddWithValue("@maximum", MaximumArchiveBytes);
        command.Parameters.AddWithValue("@limit", MaximumDevices);

        int available = 0, examined = 0, unavailable = 0, added = 0, removed = 0, unchanged = 0;
        int unsupportedBefore = 0, unsupportedAfter = 0;
        long comparisons = 0;
        var addedByCve = new Dictionary<string, int>(StringComparer.Ordinal);
        var removedByCve = new Dictionary<string, int>(StringComparer.Ordinal);
        int softwareRules = previous.Count(IsSoftwareRule) + proposed.Count(IsSoftwareRule);
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            token.ThrowIfCancellationRequested();
            available = reader.GetInt32(5);
            try
            {
                if (reader.IsDBNull(2) || reader.IsDBNull(3) || reader.IsDBNull(4))
                    throw new InvalidDataException("Verified archive unavailable.");
                byte[] encrypted = reader.GetFieldValue<byte[]>(4);
                string hash = Convert.ToHexString(SHA256.HashData(encrypted));
                if (!hash.Equals(reader.GetString(2), StringComparison.OrdinalIgnoreCase) ||
                    !hash.Equals(reader.GetString(3), StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Verified archive digest mismatch.");
                using var recipient = resolveRecipient(Vax2Envelope.ReadRecipientId(encrypted));
                Vax2Evidence evidence = Vax2Envelope.Decrypt(encrypted, recipient.RecipientId, recipient.Key);
                try
                {
                    ValidatedScan validated = ScanResultValidator.DeserializeAndValidate(evidence.Plaintext, DateTimeOffset.UtcNow);
                    ScanResult scan = validated.Result;
                    if (validated.SchemaVersion != evidence.SchemaVersion || validated.SchemaVersion != 2 ||
                        Guid.Parse(scan.ScanId) != Guid.Parse(reader.GetString(0)) ||
                        scan.DeviceFingerprint != reader.GetString(1) ||
                        !scan.ModuleOutcomes.Any(outcome => outcome.Module == "InstalledSoftwareCheck" && outcome.Status == "succeeded"))
                        throw new InvalidDataException("The retained scan lacks verified software inventory.");
                    long work = (long)softwareRules * scan.InstalledSoftware.Count;
                    if (comparisons + work > MaximumComparisons)
                        throw new InvalidDataException("The sample exceeds the preview comparison limit.");
                    comparisons += work;
                    var result = Compare(scan.InstalledSoftware, previous, proposed);
                    added += result.Added;
                    removed += result.Removed;
                    unchanged += result.Unchanged;
                    unsupportedBefore += result.UnsupportedBefore;
                    unsupportedAfter += result.UnsupportedAfter;
                    foreach (string id in result.AddedIds) addedByCve[id] = addedByCve.GetValueOrDefault(id) + 1;
                    foreach (string id in result.RemovedIds) removedByCve[id] = removedByCve.GetValueOrDefault(id) + 1;
                    examined++;
                }
                finally { CryptographicOperations.ZeroMemory(evidence.Plaintext); }
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or CryptographicException or
                                       JsonException or ArgumentException or UnauthorizedAccessException)
            {
                unavailable++;
            }
        }

        return new(available, examined, unavailable, added, removed, unchanged, unsupportedBefore, unsupportedAfter,
            previous.Count(rule => !IsSoftwareRule(rule)) + proposed.Count(rule => !IsSoftwareRule(rule)), addedByCve, removedByCve);
    }
}
