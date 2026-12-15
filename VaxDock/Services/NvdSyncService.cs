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

    public async Task SyncDefinitionsAsync(string apiKey, IProgress<string>? progress = null)
    {
        if (!_client.DefaultRequestHeaders.Contains("User-Agent"))
        {
            _client.DefaultRequestHeaders.Add("User-Agent", "VaxDrive-VaxAgent/2.0.0");
        }

        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            if (_client.DefaultRequestHeaders.Contains("apiKey"))
                _client.DefaultRequestHeaders.Remove("apiKey");
                
            _client.DefaultRequestHeaders.Add("apiKey", apiKey);
        }

        DefinitionPack pack = new DefinitionPack
        {
            PackVersion = $"candidate-{DateTime.UtcNow:yyyyMMddHHmmss}",
            Generated = DateTime.UtcNow.ToString("O"),
            ExpiresAt = DateTime.UtcNow.AddDays(30).ToString("O"),
            Sequence = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            PublisherKeyId = "UNPUBLISHED",
            SoftwareCveRules = new List<SoftwareCveRule>(),
            RemediationCards = new List<RemediationCard>()
        };

        var queries = new List<(string Type, string Value)>
        {
            ("keyword", "Siemens"),
            ("keyword", "Mitsubishi"),
            ("keyword", "Toyopuc"),
            ("keyword", "Windows Embedded")
        };

        var topCves = new[] { 
            "CVE-2017-0144", "CVE-2019-0708", "CVE-2021-34527", "CVE-2020-0601",
            "CVE-2017-0147", "CVE-2019-1040", "CVE-2020-1472", "CVE-2021-44228",
            "CVE-2018-7600", "CVE-2022-30190", "CVE-2017-0290", "CVE-2019-0803",
            "CVE-2021-26855", "CVE-2022-21907", "CVE-2023-23397", "CVE-2021-1675",
            "CVE-2016-0099", "CVE-2020-16898", "CVE-2017-8464", "CVE-2019-0211"
        };

        foreach (var cve in topCves)
        {
            queries.Add(("cve", cve));
        }


        Directory.CreateDirectory(appDataDir);
        using var syncLock = new FileStream(Path.Combine(appDataDir, ".sync.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        var end = DateTimeOffset.UtcNow;
        var start = end.AddDays(-90);
        var previous = new DirectoryInfo(appDataDir).EnumerateFiles("candidate_*.json")
            .OrderByDescending(file => file.LastWriteTimeUtc).FirstOrDefault();
        var records = new Dictionary<string, SoftwareCveRule>();
        string sourceDirectory = Path.Combine(appDataDir, "nvd-source");
        Directory.CreateDirectory(sourceDirectory);
        if (previous != null)
        {
            var bytes = VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.ReadBounded(previous.FullName,
                VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.MaximumPackBytes);
            var prior = JsonSerializer.Deserialize<DefinitionPack>(bytes);
            if (prior?.SoftwareCveRules is { } priorRules)
            {
                foreach (var rule in priorRules)
                    if (rule?.Match?.Type == "unreviewed" && !string.IsNullOrEmpty(rule.Id))
                        records[rule.Id] = rule;
                if (!prior.PackVersion.StartsWith("incremental-v2-", StringComparison.Ordinal))
                    foreach (var batch in records.Keys.Where(IsCveId).OrderBy(id => id, StringComparer.Ordinal).Chunk(20))
                        queries.Add(("refresh", string.Join(",", batch)));

                if (prior.PackVersion.StartsWith("incremental-v2-", StringComparison.Ordinal) && DateTimeOffset.TryParse(prior.Generated, out var last) &&
                    last > start && last <= end)
                    start = last.AddMinutes(-10);
            }
        }
        pack.Generated = end.ToString("O");
        pack.PackVersion = $"incremental-v2-{end:yyyyMMddHHmmss}";
        string window = $"lastModStartDate={start.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fff}Z&lastModEndDate={end.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fff}Z";
        var errors = new List<string>();

        foreach (var query in queries)
        {
            progress?.Report($"Querying NVD for {(query.Type == "keyword" ? "keyword" : "CVE")}: {query.Value}...");
            int maxRetries = 5;
            int currentRetry = 0;
            int offset = 0;
            bool success = false;

            while (!success && currentRetry < maxRetries)
            {
                try
                {
                    string encodedValue = Uri.EscapeDataString(query.Value);
                    string url = query.Type == "keyword" 
                        ? $"https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=200&startIndex={offset}&{window}&keywordSearch={encodedValue}"
                                                : query.Type == "refresh"
                            ? $"https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds={encodedValue}"
                            : $"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={encodedValue}";

                    using var response = await _client.GetAsync(url);
                    
                    if (response.StatusCode == System.Net.HttpStatusCode.ServiceUnavailable ||
                        response.StatusCode == System.Net.HttpStatusCode.TooManyRequests)
                    {
                        throw new HttpRequestException($"Rate limit or 503 hit. Status: {response.StatusCode}");
                    }

                    response.EnsureSuccessStatusCode();

                    var jsonString = await response.Content.ReadAsStringAsync();
                    using var doc = JsonDocument.Parse(jsonString);

                    var vulnerabilities = doc.RootElement.GetProperty("vulnerabilities");
                    if (query.Type == "refresh")
                    {
                        var returnedIds = vulnerabilities.EnumerateArray()
                            .Select(item => item.GetProperty("cve").GetProperty("id").GetString())
                            .ToHashSet(StringComparer.Ordinal);
                        if (query.Value.Split(',').Any(id => !returnedIds.Contains(id)))
                            throw new JsonException("NVD omitted one or more saved CVEs from the refresh.");
                    }
                    foreach (var vuln in vulnerabilities.EnumerateArray())
                    {
                        var cve = vuln.GetProperty("cve");
                        string id = cve.GetProperty("id").GetString() ?? "UNKNOWN";
                        
                        if (!IsCveId(id)) continue;
                        string source = Path.Combine(sourceDirectory, id + ".json");
                        File.WriteAllText(source + ".pending", cve.GetRawText());
                        File.Move(source + ".pending", source, overwrite: true);
                        if (cve.TryGetProperty("vulnStatus", out var status) && status.GetString() == "Rejected")
                        {
                            records.Remove(id);
                            continue;
                        }

                        records[id] = ParseCandidate(cve, id, records.TryGetValue(id, out var saved) ? saved.Component : query.Value);
                    }

                    int count = vulnerabilities.GetArrayLength();
                    int total = doc.RootElement.GetProperty("totalResults").GetInt32();
                    if (count == 0 && offset < total)
                        throw new JsonException("NVD returned an incomplete page.");
                    offset += count;
                    success = offset >= total || query.Type != "keyword";
                    currentRetry = 0;
                    progress?.Report($"{query.Value} · {offset} of {total} records");
                    await delay(string.IsNullOrWhiteSpace(apiKey) ? 6500 : 1000);
                }
                catch (Exception ex) when (ex is HttpRequestException || ex is JsonException || ex is TaskCanceledException)
                {
                    currentRetry++;
                    if (currentRetry >= maxRetries)
                    {
                        errors.Add($"Failed for '{query.Value}' after {maxRetries} retries: {ex.Message}");
                    }
                    else
                    {
                        int delayMs = (int)Math.Pow(2, currentRetry) * 1000 + new Random().Next(0, 1000);
                        await delay(delayMs);
                    }
                }
            }
        }

        if (errors.Count > 0)
            throw new InvalidOperationException("Sync incomplete. The previous download is still available. " + errors[0]);
        if (records.Count == 0)
            throw new InvalidOperationException("NVD returned no candidate records.");

        pack.SoftwareCveRules = records.Values.ToList();
        pack.RemediationCards = records.Values.Select(rule => new RemediationCard
        {
            Id = rule.RemediationId,
            Title = $"Remediate {rule.Id}",
            Status = "VendorAdvisory"
        }).ToList();
        SaveCandidate(pack, appDataDir, end);
    }

    internal static int RebuildSuggestions(string directory)
    {
        using var syncLock = new FileStream(Path.Combine(directory, ".sync.lock"), FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        var latest = new DirectoryInfo(directory).EnumerateFiles("candidate_*.json")
            .OrderByDescending(file => file.LastWriteTimeUtc).ThenByDescending(file => file.Name, StringComparer.Ordinal)
            .FirstOrDefault() ?? throw new InvalidOperationException("Download NVD definitions first.");
        var bytes = VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.ReadBounded(latest.FullName,
            VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.MaximumPackBytes);
        var pack = JsonSerializer.Deserialize<DefinitionPack>(bytes) ?? throw new JsonException("Invalid candidate pack.");
        int rebuilt = 0;
        foreach (var rule in pack.SoftwareCveRules.ToArray())
        {
            if (!IsCveId(rule.Id) || rule.Match?.Type != "unreviewed") continue;
            string path = Path.Combine(directory, "nvd-source", rule.Id + ".json");
            if (!File.Exists(path)) continue;
            var raw = VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.ReadBounded(path, 4 * 1024 * 1024);
            using var doc = JsonDocument.Parse(raw);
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

        if (rebuilt > 0)
            SaveCandidate(pack, directory, DateTimeOffset.UtcNow);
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

        var options = NvdReviewSuggestions.Options(cve)
            .DistinctBy(option => (option.SoftwareName, option.MinVersion, option.MaxVersion)).ToArray();
        var advisories = NvdReviewSuggestions.References(cve, true);
        return new SoftwareCveRule
        {
            Id = id,
            Severity = severity,
            Component = component,
            Status = "NeedsApplicabilityReview",
            RemediationId = $"REM-{id}",
            AdvisoryUrl = advisories.Length == 1 ? advisories[0] : null,
            CandidateSources = advisories.Concat(NvdReviewSuggestions.References(cve, false)).Distinct().ToArray(),
            CandidateOptions = options.Length > 1 ? options : null,
            Match = options.Length == 1 ? options[0] : new RuleMatch { Type = "unreviewed" }
        };
    }

    private static void SaveCandidate(DefinitionPack pack, string directory, DateTimeOffset end)
    {
        byte[] data = JsonSerializer.SerializeToUtf8Bytes(pack, new JsonSerializerOptions
        {
            DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
        });
        if (data.LongLength > VaxDrive.Shared.Definitions.TrustedDefinitionPackLoader.MaximumPackBytes)
            throw new InvalidOperationException("The combined download exceeds the review size limit. Previous data retained.");

        string filePath = Path.Combine(directory, $"candidate_{end:yyyyMMdd_HHmmss_fff}.json");
        File.WriteAllBytes(filePath + ".pending", data);
        File.Move(filePath + ".pending", filePath);
    }

    private static bool IsCveId(string id) => id.Length <= 40 &&
        System.Text.RegularExpressions.Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,}\z");
}