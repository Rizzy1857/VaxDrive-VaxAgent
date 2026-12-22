using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using VaxDrive.Models;

namespace VaxDrive.VaxDock.Services;

public class NvdSyncService
{
    private readonly HttpClient _client;
    private readonly string appDataDir;
    private readonly Func<int, Task> delay;

    public NvdSyncService() : this(new HttpClient(),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VaxDock", "definitions"), Task.Delay) { }

    internal NvdSyncService(HttpClient client, string directory, Func<int, Task> wait)
    {
        _client = client;
        appDataDir = directory;
        delay = wait;
    }

    internal const int MaximumCandidateBytes = 32 * 1024 * 1024;
    private const int MaximumResponseBytes = 16 * 1024 * 1024;
    private const int MaximumSourceBytes = 4 * 1024 * 1024;
    private const string IncrementalVersion = "incremental-v3-";

    public async Task SyncDefinitionsAsync(string apiKey, IProgress<string>? progress = null)
    {
        if (!_client.DefaultRequestHeaders.Contains("User-Agent"))
            _client.DefaultRequestHeaders.Add("User-Agent", "VaxDrive-VaxAgent/2.0.0");
        _client.DefaultRequestHeaders.Remove("apiKey");
        if (!string.IsNullOrWhiteSpace(apiKey))
            _client.DefaultRequestHeaders.Add("apiKey", apiKey);

        Directory.CreateDirectory(appDataDir);
        using var syncLock = new FileStream(Path.Combine(appDataDir, ".sync.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        var end = DateTimeOffset.UtcNow;
        var start = end.AddDays(-90);
        var previous = LatestCandidate(appDataDir);
        var records = new Dictionary<string, SoftwareCveRule>(StringComparer.Ordinal);
        var queries = new List<(string Type, string Value, DateTimeOffset From, DateTimeOffset To)>();
        string[] seeds =
        [
            "CVE-2017-0144", "CVE-2019-0708", "CVE-2021-34527", "CVE-2020-0601",
            "CVE-2017-0147", "CVE-2019-1040", "CVE-2020-1472", "CVE-2021-44228",
            "CVE-2018-7600", "CVE-2022-30190", "CVE-2017-0290", "CVE-2019-0803",
            "CVE-2021-26855", "CVE-2022-21907", "CVE-2023-23397", "CVE-2021-1675",
            "CVE-2016-0099", "CVE-2020-16898", "CVE-2017-8464", "CVE-2019-0211"
        ];
        foreach (string id in seeds)
            queries.Add(("cve", id, default, default));

        string stem = $"candidate_{end:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}";
        string candidatePath = Path.Combine(appDataDir, stem + ".json");
        string sourceDirectory = Path.Combine(appDataDir, "nvd-source", stem);
        Directory.CreateDirectory(sourceDirectory);
        bool published = false;
        try
        {
            if (previous is not null)
            {
                var prior = ReadCandidate(previous.FullName);
                bool currentFormat = prior.PackVersion.StartsWith(IncrementalVersion, StringComparison.Ordinal);
                if ((currentFormat || prior.PackVersion.StartsWith("incremental-v2-", StringComparison.Ordinal)) &&
                    DateTimeOffset.TryParse(prior.Generated, out var last) && last <= end)
                    start = last.AddMinutes(-10);
                string previousSources = SourceDirectory(appDataDir, previous);
                var refresh = new HashSet<string>(StringComparer.Ordinal);
                foreach (var rule in prior.SoftwareCveRules)
                {
                    if (rule?.Match?.Type != "unreviewed" || !IsCveId(rule.Id)) continue;
                    records[rule.Id] = rule;
                    string rawPath = Path.Combine(previousSources, rule.Id + ".json");
                    if (!currentFormat || !File.Exists(rawPath))
                        refresh.Add(rule.Id);
                    if (File.Exists(rawPath))
                        File.WriteAllBytes(Path.Combine(sourceDirectory, rule.Id + ".json"),
                            VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.ReadBounded(rawPath, MaximumSourceBytes));
                }
                foreach (var batch in refresh.OrderBy(id => id, StringComparer.Ordinal).Chunk(20))
                    queries.Add(("refresh", string.Join(",", batch), default, default));
            }

            foreach (var window in ModificationWindows(start, end))
                foreach (string keyword in new[] { "Siemens", "Mitsubishi", "Toyopuc", "Windows Embedded" })
                    queries.Add(("keyword", keyword, window.From, window.To));

            foreach (var query in queries)
            {
                int offset = 0;
                int retries = 0;
                int pages = 0;
                while (true)
                {
                    try
                    {
                        if (pages >= 1000)
                            throw new InvalidOperationException("NVD pagination exceeded the review safety limit.");
                        string encoded = Uri.EscapeDataString(query.Value);
                        string url = query.Type switch
                        {
                            "keyword" => $"https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=200&startIndex={offset}&lastModStartDate={query.From.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fff}Z&lastModEndDate={query.To.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fff}Z&keywordSearch={encoded}",
                            "refresh" => $"https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds={encoded}",
                            _ => $"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={encoded}"
                        };
                        progress?.Report($"NVD {query.Type}: {query.Value} (offset {offset})");
                        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
                        using var response = await _client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                        response.EnsureSuccessStatusCode();
                        using var doc = await ReadResponseAsync(response, timeout.Token);
                        var root = doc.RootElement;
                        var vulnerabilities = root.GetProperty("vulnerabilities");
                        int count = vulnerabilities.GetArrayLength();
                        int total = root.GetProperty("totalResults").GetInt32();
                        if (total < 0 || count > total - offset ||
                            (root.TryGetProperty("startIndex", out var reportedOffset) && reportedOffset.GetInt32() != offset) ||
                            (count == 0 && offset < total))
                            throw new JsonException("NVD returned an inconsistent or incomplete page.");

                        var page = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
                        foreach (var item in vulnerabilities.EnumerateArray())
                        {
                            var cve = item.GetProperty("cve");
                            string? id = cve.GetProperty("id").GetString();
                            if (id is null || !IsCveId(id) || !page.TryAdd(id, cve))
                                throw new JsonException("NVD returned an invalid or duplicate CVE ID.");
                        }
                        if (query.Type != "keyword" &&
                            (total != count || !page.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(query.Value.Split(','))))
                            throw new JsonException("NVD omitted one or more requested CVEs.");

                        foreach (var (id, cve) in page)
                        {
                            // Reject records from an older page or overlapping historical window.
                            string sourcePath = Path.Combine(sourceDirectory, id + ".json");
                            if (File.Exists(sourcePath) && SourceIsNewer(sourcePath, cve)) continue;
                            byte[] raw = System.Text.Encoding.UTF8.GetBytes(cve.GetRawText());
                            if (raw.Length > MaximumSourceBytes)
                                throw new JsonException("An NVD source record exceeds the local review limit.");
                            File.WriteAllBytes(sourcePath + ".pending", raw);
                            File.Move(sourcePath + ".pending", sourcePath, overwrite: true);
                            if (cve.TryGetProperty("vulnStatus", out var status) && status.GetString() == "Rejected")
                                records.Remove(id);
                            else
                                records[id] = ParseCandidate(cve, id, records.TryGetValue(id, out var saved) ? saved.Component : query.Value);
                        }

                        offset += count;
                        pages++;
                        retries = 0;
                        progress?.Report($"{query.Value}: {offset} of {total} records");
                        await delay(string.IsNullOrWhiteSpace(apiKey) ? 6500 : 1000);
                        if (offset >= total || query.Type != "keyword") break;
                    }
                    catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException
                        or KeyNotFoundException or InvalidOperationException or FormatException)
                    {
                        if (++retries >= 5)
                            throw new InvalidOperationException($"NVD sync incomplete for {query.Type} {query.Value}; previous candidate retained.", ex);
                        await delay((int)Math.Pow(2, retries) * 1000);
                    }
                }
            }

            if (records.Count == 0)
                throw new InvalidOperationException("NVD returned no candidate records.");
            var pack = new DefinitionPack
            {
                PackVersion = $"{IncrementalVersion}{end:yyyyMMddHHmmss}",
                Generated = end.ToString("O"),
                ExpiresAt = end.AddDays(30).ToString("O"),
                Sequence = end.ToUnixTimeSeconds(),
                PublisherKeyId = "UNPUBLISHED",
                SoftwareCveRules = records.Values.OrderBy(rule => rule.Id, StringComparer.Ordinal).ToList(),
                RemediationCards = records.Values.OrderBy(rule => rule.Id, StringComparer.Ordinal).Select(rule => new RemediationCard
                {
                    Id = rule.RemediationId,
                    Title = $"Remediate {rule.Id}",
                    Status = "VendorAdvisory"
                }).ToList()
            };
            SaveCandidate(pack, candidatePath, overwrite: false);
            published = true;
        }
        finally
        {
            // The generated, unpublished source folder has no candidate pointer. Preserve previous snapshots.
            if (!published)
            {
                foreach (string file in Directory.EnumerateFiles(sourceDirectory))
                    File.Delete(file);
                Directory.Delete(sourceDirectory);
            }
        }
    }

    internal static IEnumerable<(DateTimeOffset From, DateTimeOffset To)> ModificationWindows(DateTimeOffset start, DateTimeOffset end)
    {
        if (start > end || (end - start).TotalDays > 365 * 35) throw new InvalidDataException("Invalid NVD checkpoint time.");
        while (start < end)
        {
            DateTimeOffset next = start.AddDays(90);
            if (next > end) next = end;
            yield return (start, next);
            start = next;
        }
    }

    private static bool SourceIsNewer(string path, JsonElement candidate)
    {
        using var prior = JsonDocument.Parse(VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.ReadBounded(path, MaximumSourceBytes));
        return prior.RootElement.TryGetProperty("lastModified", out var old) &&
            candidate.TryGetProperty("lastModified", out var received) &&
            old.TryGetDateTimeOffset(out var oldTime) && received.TryGetDateTimeOffset(out var newTime) &&
            oldTime > newTime;
    }

    private static async Task<JsonDocument> ReadResponseAsync(HttpResponseMessage response, CancellationToken token)
    {
        if (response.Content.Headers.ContentLength is > MaximumResponseBytes)
            throw new JsonException("NVD response exceeds the review limit.");
        using var input = await response.Content.ReadAsStreamAsync(token);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16384];
        int read;
        while ((read = await input.ReadAsync(chunk.AsMemory(), token)) != 0)
        {
            if (buffer.Length + read > MaximumResponseBytes)
                throw new JsonException("NVD response exceeds the review limit.");
            buffer.Write(chunk, 0, read);
        }
        return JsonDocument.Parse(buffer.ToArray(), new JsonDocumentOptions { MaxDepth = 64, AllowDuplicateProperties = false });
    }

    private static FileInfo? LatestCandidate(string directory) => new DirectoryInfo(directory).EnumerateFiles("candidate_*.json")
        .OrderByDescending(file => file.LastWriteTimeUtc).ThenByDescending(file => file.Name, StringComparer.Ordinal).FirstOrDefault();

    private static string SourceDirectory(string directory, FileInfo candidate)
    {
        string root = Path.Combine(directory, "nvd-source");
        string snapshot = Path.Combine(root, Path.GetFileNameWithoutExtension(candidate.Name));
        return Directory.Exists(snapshot) || System.Text.RegularExpressions.Regex.IsMatch(candidate.Name, @"_[a-f0-9]{32}\.json$") ? snapshot : root;
    }

    private static DefinitionPack ReadCandidate(string path) =>
        JsonSerializer.Deserialize<DefinitionPack>(VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.ReadBounded(path,
            MaximumCandidateBytes),
            new JsonSerializerOptions { AllowDuplicateProperties = false }) ?? throw new JsonException("Invalid candidate pack.");

    internal static int RebuildSuggestions(string directory)
    {
        using var syncLock = new FileStream(Path.Combine(directory, ".sync.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        var latest = LatestCandidate(directory) ?? throw new InvalidOperationException("Download NVD definitions first.");
        var pack = ReadCandidate(latest.FullName);
        string sources = SourceDirectory(directory, latest);
        int rebuilt = 0;
        foreach (var rule in pack.SoftwareCveRules.ToArray())
        {
            if (!IsCveId(rule.Id) || rule.Match?.Type != "unreviewed") continue;
            string path = Path.Combine(sources, rule.Id + ".json");
            if (!File.Exists(path))
            {
                rule.CandidateDiagnostics = ["Original NVD source missing. Refresh saved IDs."];
                continue;
            }
            using var doc = JsonDocument.Parse(VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.ReadBounded(path, MaximumSourceBytes));
            var cve = doc.RootElement;
            if (cve.GetProperty("id").GetString() != rule.Id)
                throw new JsonException("Saved NVD record does not match its CVE ID.");
            int index = pack.SoftwareCveRules.IndexOf(rule);
            if (cve.TryGetProperty("vulnStatus", out var status) && status.GetString() == "Rejected")
                pack.SoftwareCveRules.RemoveAt(index);
            else
                pack.SoftwareCveRules[index] = ParseCandidate(cve, rule.Id, rule.Component);
            rebuilt++;
        }
        SaveCandidate(pack, latest.FullName, overwrite: true);
        return rebuilt;
    }

    private static SoftwareCveRule ParseCandidate(JsonElement cve, string id, string component)
    {
        string severity = "Unknown";
        if (cve.TryGetProperty("metrics", out var metrics) && metrics.ValueKind == JsonValueKind.Object && metrics.TryGetProperty("cvssMetricV31", out var v31Array) && v31Array.GetArrayLength() > 0)
        {
            severity = v31Array[0].GetProperty("cvssData").GetProperty("baseSeverity").GetString() ?? "Medium";
        }
        else if (metrics.ValueKind == JsonValueKind.Object && metrics.TryGetProperty("cvssMetricV2", out var v2Array) && v2Array.GetArrayLength() > 0)
        {
            severity = v2Array[0].GetProperty("baseSeverity").GetString() ?? "Medium";
        }

        var analysis = NvdReviewSuggestions.Analyze(cve);
        var options = analysis.Options.ToArray();
        var advisories = NvdReviewSuggestions.References(cve, true);
        return new SoftwareCveRule
        {
            Id = id,
            Severity = severity,
            Component = component,
            Status = "NeedsApplicabilityReview",
            RemediationId = $"REM-{id}",
            AdvisoryUrl = advisories.Length == 1 ? advisories[0] : null,
            CandidateDiagnostics = analysis.Diagnostics,
            CandidateParserVersion = NvdReviewSuggestions.ParserVersion,
            CandidateSources = advisories.Concat(NvdReviewSuggestions.References(cve, false)).Distinct().ToArray(),
            CandidateOptions = options.Length > 1 ? options : null,
            Match = options.Length == 1 ? options[0] : new RuleMatch { Type = "unreviewed" }
        };
    }

    private static void SaveCandidate(DefinitionPack pack, string filePath, bool overwrite)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(pack, new JsonSerializerOptions
        {
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        });
        if (data.LongLength > MaximumCandidateBytes)
            throw new InvalidOperationException("The combined download exceeds the review size limit. Previous data retained.");

        File.WriteAllBytes(filePath + ".pending", data);
        File.Move(filePath + ".pending", filePath, overwrite);
    }

    private static bool IsCveId(string id) => id.Length <= 40 &&
        System.Text.RegularExpressions.Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,}\z");
}