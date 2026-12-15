using System;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using VaxDrive.Models;

namespace VaxDrive.VaxDock.Services;

internal static class NvdReviewSuggestions
{
    internal static IEnumerable<RuleMatch> Options(JsonElement cve)
    {
        foreach (var configuration in Items(cve, "configurations").Where(Simple))
        foreach (var node in Items(configuration, "nodes").Where(Simple))
        {
            if (node.TryGetProperty("children", out _)) continue;
            foreach (var match in Items(node, "cpeMatch"))
            {
                if (!match.TryGetProperty("vulnerable", out var vulnerable) || vulnerable.ValueKind != JsonValueKind.True)
                    continue;
                var option = Parse(match);
                if (option.SoftwareName is not null)
                    yield return option;
            }
        }
    }

    private static IEnumerable<JsonElement> Items(JsonElement parent, string key)
    {
        if (parent.TryGetProperty(key, out var list) && list.ValueKind == JsonValueKind.Array)
            foreach (var item in list.EnumerateArray())
                if (item.ValueKind == JsonValueKind.Object)
                    yield return item;
    }

    private static RuleMatch Parse(JsonElement match)
    {
        var result = new RuleMatch { Type = "unreviewed" };
        string[] parts = Read(match, "criteria").Split(':');
        if (parts.Length != 13 || parts[0] != "cpe" || parts[1] != "2.3" || parts[2] != "a" ||
            !Regex.IsMatch(parts[4], @"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,254}\z") ||
            parts.Skip(6).Any(part => part != "*"))
            return result;

        result.SoftwareName = parts[4].Replace('_', ' ');
        bool lowerExclusive = match.TryGetProperty("versionStartExcluding", out _);
        bool upperExclusive = match.TryGetProperty("versionEndExcluding", out _);
        bool lowerInclusive = match.TryGetProperty("versionStartIncluding", out _);
        bool upperInclusive = match.TryGetProperty("versionEndIncluding", out _);
        if ((lowerExclusive && lowerInclusive) || (upperExclusive && upperInclusive))
            return result;

        string lower = Read(match, lowerExclusive ? "versionStartExcluding" : "versionStartIncluding");
        string upper = Read(match, upperExclusive ? "versionEndExcluding" : "versionEndIncluding");
        if (parts[5] != "*")
        {
            if (lowerExclusive || upperExclusive || lowerInclusive || upperInclusive)
                return result;
            lower = upper = parts[5];
        }

        if (!DefinitionVersionRange.TryParse(lowerExclusive ? ">" + lower : lower,
                upperExclusive ? "<" + upper : upper, out _, out _) ||
            ((lowerInclusive || lowerExclusive) && lower.Length == 0) ||
            ((upperInclusive || upperExclusive) && upper.Length == 0))
            return result;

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
