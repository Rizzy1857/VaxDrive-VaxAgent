using System;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using VaxDrive.Models;

namespace VaxDrive.VaxDock.Services;

internal static class NvdReviewSuggestions
{
    internal const int ParserVersion = 2;
    internal sealed record Analysis(IReadOnlyList<RuleMatch> Options, string[] Diagnostics);

    internal static string ProductKey(RuleMatch match) =>
        string.IsNullOrWhiteSpace(match.CandidateVendor) ? match.SoftwareName ?? "" :
            $"{match.CandidateVendor} / {match.SoftwareName}";

    internal static IEnumerable<RuleMatch> Options(JsonElement cve) => Analyze(cve).Options;

    internal static Analysis Analyze(JsonElement cve)
    {
        var options = new List<RuleMatch>();
        var diagnostics = new HashSet<string>(StringComparer.Ordinal);
        var configurations = Items(cve, "configurations").ToArray();
        if (configurations.Length == 0)
            diagnostics.Add("NVD configuration data is unavailable.");
        foreach (var configuration in configurations)
        {
            if (!Simple(configuration))
            {
                diagnostics.Add("Conditional or negated applicability requires independent review.");
                continue;
            }
            var nodes = Items(configuration, "nodes").ToArray();
            if (nodes.Length == 0) diagnostics.Add("NVD configuration has no applicability nodes.");
            foreach (var node in nodes)
            {
                if (!Simple(node) || node.TryGetProperty("children", out _))
                {
                    diagnostics.Add("Conditional or nested applicability requires independent review.");
                    continue;
                }
                var matches = Items(node, "cpeMatch").ToArray();
                if (matches.Any(match => !match.TryGetProperty("vulnerable", out var vulnerable) ||
                    vulnerable.ValueKind != JsonValueKind.True))
                {
                    diagnostics.Add("Platform dependencies or exclusions require independent review.");
                    continue;
                }
                foreach (var match in matches)
                {
                    var option = Parse(match, diagnostics);
                    if (option.SoftwareName is not null)
                        options.Add(option);
                }
            }
        }
        if (options.Count == 0 && diagnostics.Count == 0)
            diagnostics.Add("No supported affected product was reported.");
        return new(options.DistinctBy(option => (ProductKey(option), option.MinVersion, option.MaxVersion)).ToArray(),
            diagnostics.OrderBy(value => value, StringComparer.Ordinal).ToArray());
    }

    private static IEnumerable<JsonElement> Items(JsonElement parent, string key)
    {
        if (parent.TryGetProperty(key, out var list) && list.ValueKind == JsonValueKind.Array)
            foreach (var item in list.EnumerateArray())
                if (item.ValueKind == JsonValueKind.Object)
                    yield return item;
    }

    private static RuleMatch Parse(JsonElement match, HashSet<string> diagnostics)
    {
        var result = new RuleMatch { Type = "unreviewed" };
        string[] parts = Read(match, "criteria").Split(':');
        if (parts.Length != 13 || parts[0] != "cpe" || parts[1] != "2.3" || parts[2] != "a" ||
            !Regex.IsMatch(parts[3], @"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,254}\z") ||
            !Regex.IsMatch(parts[4], @"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,254}\z") ||
            parts.Skip(6).Any(part => part != "*"))
        {
            diagnostics.Add("Unsupported firmware, operating system, hardware or constrained CPE product.");
            return result;
        }

        result.CandidateVendor = parts[3].Replace('_', ' ');
        result.SoftwareName = parts[4].Replace('_', ' ');
        bool lowerExclusive = match.TryGetProperty("versionStartExcluding", out _);
        bool upperExclusive = match.TryGetProperty("versionEndExcluding", out _);
        bool lowerInclusive = match.TryGetProperty("versionStartIncluding", out _);
        bool upperInclusive = match.TryGetProperty("versionEndIncluding", out _);
        if ((lowerExclusive && lowerInclusive) || (upperExclusive && upperInclusive))
        {
            diagnostics.Add("Conflicting version boundaries require independent review.");
            return result;
        }

        string lower = Read(match, lowerExclusive ? "versionStartExcluding" : "versionStartIncluding");
        string upper = Read(match, upperExclusive ? "versionEndExcluding" : "versionEndIncluding");
        if (parts[5] != "*")
        {
            if (lowerExclusive || upperExclusive || lowerInclusive || upperInclusive)
            {
                diagnostics.Add("Conflicting exact and ranged versions require independent review.");
                return result;
            }
            lower = upper = parts[5];
        }

        if (!DefinitionVersionRange.TryParse(lowerExclusive ? ">" + lower : lower,
                upperExclusive ? "<" + upper : upper, out _, out _) ||
            ((lowerInclusive || lowerExclusive) && lower.Length == 0) ||
            ((upperInclusive || upperExclusive) && upper.Length == 0))
        {
            diagnostics.Add("Affected version bounds are absent, nonnumeric or unsupported.");
            return result;
        }

        result.MinVersion = lowerExclusive ? ">" + lower : lower;
        result.MaxVersion = upperExclusive ? "<" + upper : upper;
        return result;
    }

    internal static string[] References(JsonElement cve, bool advisoryOnly) =>
        Items(cve, "references")
            .Where(reference => !advisoryOnly || (reference.TryGetProperty("tags", out var tags) &&
                tags.ValueKind == JsonValueKind.Array && tags.EnumerateArray().Any(tag =>
                    tag.ValueKind == JsonValueKind.String && tag.GetString() == "Vendor Advisory")))
            .Select(reference => Read(reference, "url"))
            .Where(url => url.Length <= 2048 && Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
                uri.Scheme == Uri.UriSchemeHttps && uri.Host.Length > 0 && uri.UserInfo.Length == 0)
            .Distinct(StringComparer.Ordinal).Take(12).ToArray();

    internal static string RecordUrl(string id) =>
        id is not null && Regex.IsMatch(id, @"\ACVE-[0-9]{4}-[0-9]{4,}\z")
            ? "https://nvd.nist.gov/vuln/detail/" + id : "";

    private static bool Simple(JsonElement value) =>
        value.ValueKind == JsonValueKind.Object &&
        (!value.TryGetProperty("operator", out _) || Read(value, "operator") == "OR") &&
        (!value.TryGetProperty("negate", out var negate) || negate.ValueKind == JsonValueKind.False);

    private static string Read(JsonElement value, string name) =>
        value.TryGetProperty(name, out var property) && property.ValueKind == JsonValueKind.String
            ? property.GetString() ?? "" : "";
}
