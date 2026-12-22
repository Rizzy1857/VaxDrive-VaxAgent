using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;

namespace VaxDrive.VaxDock.Services;

internal static class CnaAdvisoryReview
{
    internal const int MaximumRecordBytes = 4 * 1024 * 1024;
    internal sealed record Analysis(string Digest, RuleMatch[] Options, string[] Evidence, string[] References);

    internal static string RecordUrl(string id) => "https://www.cve.org/CVERecord?id=" + id;

    internal static string SavedPath(string directory, string id)
    {
        if (!Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,19}\z"))
            throw new InvalidDataException("Invalid CVE identifier.");
        return Path.Combine(directory, "cna-source", id + ".json");
    }

    private static readonly HttpClient CveClient = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(30)
    };

    internal static Task<Analysis> FetchAsync(string directory, string id, CancellationToken token) =>
        FetchAsync(CveClient, directory, id, token);

    internal static async Task<Analysis> FetchAsync(HttpClient client, string directory, string id, CancellationToken token)
    {
        _ = SavedPath(directory, id);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        token = deadline.Token;
        var parts = id.Split('-');
        // The official CVE List groups identifiers by year and the thousands prefix.
        var uri = new Uri($"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{parts[1]}/{parts[2][..^3]}xxx/{id}.json");
        using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token);
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength is > MaximumRecordBytes)
            throw new InvalidDataException("CVE record exceeds the review size limit.");
        using var stream = await response.Content.ReadAsStreamAsync(token);
        using var data = new MemoryStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk.AsMemory(), token)) != 0)
        {
            if (data.Length + read > MaximumRecordBytes)
                throw new InvalidDataException("CVE record exceeds the review size limit.");
            data.Write(chunk, 0, read);
        }
        token.ThrowIfCancellationRequested();
        return Save(data.ToArray(), directory, id);
    }

    internal static Analysis Import(string file, string directory, string id)
    {
        return Save(TrustedDefinitionPackLoader.ReadBounded(file, MaximumRecordBytes), directory, id);
    }

    private static Analysis Save(byte[] data, string directory, string id)
    {
        var analysis = Analyze(data, id);
        string path = SavedPath(directory, id);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string history = Path.Combine(directory, "cna-source", "history", id);
        Directory.CreateDirectory(history);
        string archived = Path.Combine(history, analysis.Digest + ".json");
        if (!File.Exists(archived))
        {
            string stagedArchive = archived + "." + Guid.NewGuid().ToString("N") + ".pending";
            try
            {
                using (var archive = new FileStream(stagedArchive, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    archive.Write(data);
                    archive.Flush(flushToDisk: true);
                }
                try { File.Move(stagedArchive, archived, overwrite: false); }
                catch (IOException) when (File.Exists(archived)) { }
            }
            finally { if (File.Exists(stagedArchive)) File.Delete(stagedArchive); }
        }
        if (!TrustedDefinitionPackLoader.ReadBounded(archived, MaximumRecordBytes).AsSpan().SequenceEqual(data))
            throw new InvalidDataException("The retained CNA snapshot differs from its digest.");
        string pending = path + "." + Guid.NewGuid().ToString("N") + ".pending";
        try
        {
            File.WriteAllBytes(pending, data);
            File.Move(pending, path, overwrite: true);
        }
        finally { if (File.Exists(pending)) File.Delete(pending); }
        return analysis;
    }

    internal static Analysis Analyze(byte[] data, string expectedId)
    {
        if (data.Length > MaximumRecordBytes) throw new InvalidDataException("CVE record is too large.");
        using var document = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 64, AllowDuplicateProperties = false });
        var root = document.RootElement;
        if (Read(root, "dataType") != "CVE_RECORD" ||
            !Regex.IsMatch(Read(root, "dataVersion"), @"\A5\.[0-9]+(?:\.[0-9]+)?\z") ||
            !root.TryGetProperty("cveMetadata", out var metadata) ||
            Read(metadata, "cveId") != expectedId || Read(metadata, "state") != "PUBLISHED" ||
            !root.TryGetProperty("containers", out var containers) || containers.ValueKind != JsonValueKind.Object ||
            !containers.TryGetProperty("cna", out var cna) || cna.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Choose a published CVE JSON 5 record matching the selected CVE.");

        var evidence = new List<string>();
        var options = new List<RuleMatch>();
        var products = Items(cna, "affected").ToArray();
        if (products.Length is 0 or > 100)
            throw new InvalidDataException("The record has no affected products or exceeds the review limit.");

        int totalVersions = 0;
        int totalChanges = 0;
        foreach (var product in products)
        {
            string vendor = Read(product, "vendor");
            string name = Read(product, "product");
            string key = vendor + " / " + name;
            string defaultStatus = Read(product, "defaultStatus");
            evidence.Add($"{key} (default: {Display(defaultStatus)})");
            var ranges = new List<Range>();
            bool manual = !ValidName(vendor) || !ValidName(name) ||
                new[] { "platforms", "modules", "programFiles", "programRoutines", "collectionURL", "packageName" }
                    .Any(property => product.TryGetProperty(property, out _)) ||
                defaultStatus == "affected";
            foreach (var version in Items(product, "versions"))
            {
                if (++totalVersions > 256) throw new InvalidDataException("The record exceeds the version review limit.");
                string start = Read(version, "version");
                string exclusive = Read(version, "lessThan");
                string inclusive = Read(version, "lessThanOrEqual");
                string status = Read(version, "status");
                string scheme = Read(version, "versionType");
                evidence.Add($"  {Display(start)}{(exclusive.Length > 0 ? " to <" + Display(exclusive) : inclusive.Length > 0 ? " to " + Display(inclusive) : "")}: {Display(status)} ({Display(scheme)})");
                if (version.TryGetProperty("changes", out _))
                {
                    foreach (var change in Items(version, "changes"))
                    {
                        if (++totalChanges > 256) throw new InvalidDataException("The record exceeds the status-change review limit.");
                        evidence.Add($"    from {Display(Read(change, "at"))}: {Display(Read(change, "status"))}");
                    }
                    manual = true;
                }
                if ((version.TryGetProperty("lessThan", out _) && exclusive.Length == 0) ||
                    (version.TryGetProperty("lessThanOrEqual", out _) && inclusive.Length == 0) ||
                    !TryRange(vendor, start, exclusive, inclusive, scheme, status, out var range) ||
                    (version.TryGetProperty("lessThan", out _) && version.TryGetProperty("lessThanOrEqual", out _)))
                    manual = true;
                else
                {
                    ranges.Add(range!);
                    if (range!.Interpretation is string explanation) evidence.Add("  " + explanation);
                }
            }

            if (ranges.Count == 0 || ranges.Any(range => range.Status == "unknown") ||
                ranges.SelectMany((range, index) => ranges.Skip(index + 1).Select(other => (range, other)))
                    .Any(pair => pair.range.Overlaps(pair.other)))
                manual = true;

            if (manual)
            {
                evidence.Add("  Manual review required for conditional, overlapping, unsupported, or incomplete applicability.");
                continue;
            }

            foreach (var range in ranges.Where(range => range.Status == "affected"))
                options.Add(new RuleMatch { Type = "unreviewed", CandidateVendor = vendor, SoftwareName = name,
                    MinVersion = range.Lower, MaxVersion = range.Upper, CandidateOrigin = "CNA record", VersionScheme = range.VersionScheme });
        }

        // Repeated product containers can describe different configurations; keep them for manual review.
        var repeated = products.GroupBy(product => $"{Read(product, "vendor")} / {Read(product, "product")}", StringComparer.OrdinalIgnoreCase)
            .Where(group => group.Count() > 1).Select(group => group.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (repeated.Count > 0)
        {
            options.RemoveAll(option => repeated.Contains(NvdReviewSuggestions.ProductKey(option)));
            evidence.Add("Repeated product records require manual reconciliation.");
        }

        string[] references = Items(cna, "references").Select(item => Read(item, "url"))
            .Where(url => url.Length <= 2048 && Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
                uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0)
            .Distinct(StringComparer.Ordinal).Take(32).Append(RecordUrl(expectedId)).ToArray();
        return new(Convert.ToHexString(SHA256.HashData(data)), options.ToArray(), evidence.ToArray(), references);
    }

    internal static void VerifyCurrent(string directory, SoftwareCveRule rule)
    {
        string path = SavedPath(directory, rule.Id);
        string? digest = File.Exists(path)
            ? Convert.ToHexString(SHA256.HashData(TrustedDefinitionPackLoader.ReadBounded(path, MaximumRecordBytes)))
            : null;
        if (!string.Equals(digest, rule.CandidateCnaDigest, StringComparison.Ordinal))
            throw new DefinitionPackValidationException($"{rule.Id} CNA evidence changed. Reopen review before publishing.");
        if (digest is not null)
        {
            string archived = Path.Combine(directory, "cna-source", "history", rule.Id, digest + ".json");
            if (!File.Exists(archived) || Convert.ToHexString(SHA256.HashData(TrustedDefinitionPackLoader.ReadBounded(archived, MaximumRecordBytes))) != digest)
                throw new DefinitionPackValidationException($"{rule.Id} retained CNA snapshot is missing or changed. Reimport the record.");
        }
    }

    internal static void Enrich(SoftwareCveRule rule, Analysis analysis)
    {
        var nvd = (rule.CandidateOptions is { Length: > 0 } ? rule.CandidateOptions : [rule.Match]).ToArray();
        foreach (var option in nvd) option.CandidateOrigin = "NVD";
        var comparable = nvd.Where(option => !string.IsNullOrWhiteSpace(option.SoftwareName))
            .Select(Identity).ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool differs = !comparable.SetEquals(analysis.Options.Select(Identity));
        var evidence = new List<string>(rule.CandidateDiagnostics ?? []);
        evidence.Add(differs ? "NVD and CNA product/version suggestions differ. Reconcile both sources in the review notes."
            : "CNA evidence imported. Confirm applicability and its source in the review notes.");
        evidence.Add("NVD suggestions:");
        foreach (var option in nvd)
            evidence.Add($"  {NvdReviewSuggestions.ProductKey(option)} {Display(option.MinVersion ?? "")} to {Display(option.MaxVersion ?? "")}");
        evidence.Add("Imported CNA affected and unaffected records:");
        evidence.AddRange(analysis.Evidence);
        rule.CandidateCnaDigest = analysis.Digest;
        rule.CandidateDiagnostics = evidence.ToArray();
        rule.CandidateSources = (rule.CandidateSources ?? []).Concat(analysis.References).Distinct(StringComparer.Ordinal).ToArray();
        // Keep both sources visible as separate, individually reviewed rows.
        var all = nvd.Concat(analysis.Options).ToArray();
        rule.CandidateOptions = all.Length > 1 ? all : null;
        if (all.Length == 1) rule.Match = all[0];
    }

    private static string Identity(RuleMatch match) =>
        $"{NvdReviewSuggestions.ProductKey(match)}|{match.MinVersion}|{match.MaxVersion}|{match.VersionScheme}";

    private sealed record Range(string Lower, string Upper, string Status, Version? Min, Version? Max,
        string? VersionScheme = null, string? Interpretation = null)
    {
        internal bool Overlaps(Range other) =>
            !Before(Max, Upper, other.Min) && !Before(other.Max, other.Upper, Min);

        private static bool Before(Version? end, string upper, Version? start) =>
            end is not null && start is not null && (end < start || (end == start && upper.StartsWith('<')));
    }

    private static bool TryRange(string vendor, string start, string exclusive, string inclusive, string scheme,
        string status, out Range? range)
    {
        range = null;
        if (status is not ("affected" or "unaffected" or "unknown") ||
            (exclusive.Length > 0 && inclusive.Length > 0)) return false;
        bool ranged = exclusive.Length > 0 || inclusive.Length > 0;
        string? versionScheme = null;
        string? interpretation = null;
        if (vendor.Equals("Siemens", StringComparison.OrdinalIgnoreCase) &&
            scheme.Equals("custom", StringComparison.OrdinalIgnoreCase))
        {
            // The sampled Siemens advisories use a leading V on numeric products and 0 as the earliest version.
            // Keep the original record and require reviewer confirmation of the numeric ordering.
            if (!TrySiemensVersion(start, ranged, out start) ||
                (exclusive.Length > 0 && !TrySiemensVersion(exclusive, false, out exclusive)) ||
                (inclusive.Length > 0 && !TrySiemensVersion(inclusive, false, out inclusive))) return false;
            versionScheme = SoftwareRuleMatcher.NumericVPrefix;
            interpretation = "Siemens V-prefixed numeric suggestion. Confirm the installed version format and vendor ordering before signing.";
        }
        else if (!ranged && scheme.Length == 0 && IsMitsubishiVendor(vendor) &&
                 TryMitsubishiText(start, out string textLower, out string textUpper))
        {
            start = textLower;
            inclusive = textUpper;
            ranged = true;
            interpretation = "Mitsubishi explicit text range interpreted as inclusive numeric bounds. Confirm the original advisory before signing.";
        }
        else if ((ranged && !scheme.Equals("semver", StringComparison.OrdinalIgnoreCase)) ||
                 (!ranged && scheme.Length > 0 && !scheme.Equals("semver", StringComparison.OrdinalIgnoreCase)))
            return false;

        string lower = ranged && start == "0" ? "" : start;
        string upper = ranged ? (exclusive == "*" ? "" : exclusive.Length > 0 ? "<" + exclusive : inclusive) : start;
        if (start.Length == 0 || !DefinitionVersionRange.TryParse(lower, upper, out var min, out var max)) return false;
        range = new(lower, upper, status, min, max, versionScheme, interpretation);
        return true;
    }

    private static bool TrySiemensVersion(string value, bool allowEarliest, out string normalized)
    {
        normalized = value;
        if (allowEarliest && value == "0") return true;
        if (value.Length < 2 || value[0] is not ('V' or 'v')) return false;
        normalized = value[1..];
        return DefinitionVersionRange.TryNumeric(normalized, out _);
    }

    private static bool IsMitsubishiVendor(string vendor) =>
        new[] { "Mitsubishi Electric", "Mitsubishi Electric Corporation", "Mitsubishi Electric Iconics Digital Solutions" }
            .Contains(vendor, StringComparer.OrdinalIgnoreCase);

    private static bool TryMitsubishiText(string text, out string lower, out string upper)
    {
        lower = upper = "";
        const string number = @"[0-9]{1,10}(?:\.[0-9]{1,10}){1,3}";
        var between = Regex.Match(text, $@"\AVersions?\s+(?<lower>{number})\s+to\s+(?<upper>{number})\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (between.Success)
        {
            lower = between.Groups["lower"].Value;
            upper = between.Groups["upper"].Value;
            return true;
        }
        var prior = Regex.Match(text, $@"\AVersions?\s+(?<upper>{number})\s+and prior\z",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (!prior.Success) return false;
        lower = "0";
        upper = prior.Groups["upper"].Value;
        return true;
    }

    private static bool ValidName(string value) => value.Length is > 0 and <= 256 &&
        !new[] { "n/a", "unknown", "unspecified", "none", "not applicable" }.Contains(value.Trim(), StringComparer.OrdinalIgnoreCase) &&
        !value.Any(char.IsControl) && value.Trim().Length > 0;

    private static string Display(string value) => value.Length == 0 ? "unspecified" :
        string.Concat(value.Take(256).Select(character => char.IsControl(character) ? ' ' : character));

    private static string Read(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) &&
            value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";

    private static IEnumerable<JsonElement> Items(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var items)) yield break;
        if (items.ValueKind != JsonValueKind.Array) throw new InvalidDataException("Malformed CVE record array.");
        foreach (var item in items.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) throw new InvalidDataException("Malformed CVE record entry.");
            yield return item;
        }
    }
}
