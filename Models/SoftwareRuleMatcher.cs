namespace VaxDrive.Models;

internal enum SoftwareRuleMatch
{
    NoMatch,
    Match,
    UnsupportedVersion
}

internal static class SoftwareRuleMatcher
{
    internal const string NumericVPrefix = "numeric-v-prefix";
    internal static SoftwareRuleMatch Evaluate(RuleMatch rule, SoftwareEntry software)
    {
        string target = rule.SoftwareName ?? string.Empty;
        if (target.Length == 0) return SoftwareRuleMatch.NoMatch;
        bool nameMatches = target.Length <= 7 || target.Equals("Windows", StringComparison.OrdinalIgnoreCase)
            ? software.DisplayName.Equals(target, StringComparison.OrdinalIgnoreCase) ||
                software.DisplayName.StartsWith(target + " ", StringComparison.OrdinalIgnoreCase)
            : software.DisplayName.Contains(target, StringComparison.OrdinalIgnoreCase);
        if (!nameMatches) return SoftwareRuleMatch.NoMatch;

        if (rule.VersionScheme is not (null or NumericVPrefix)) return SoftwareRuleMatch.UnsupportedVersion;
        string installedVersion = software.DisplayVersion;
        if (rule.VersionScheme == NumericVPrefix && installedVersion.Length > 0 && installedVersion[0] is 'V' or 'v')
            installedVersion = installedVersion[1..];
        string? lower = rule.MinVersion;
        string? upper = rule.MaxVersion;
        if (string.IsNullOrEmpty(lower) && string.IsNullOrEmpty(upper))
            return rule.VersionScheme is null && TryParseSemVer(installedVersion, out _) ? SoftwareRuleMatch.Match : SoftwareRuleMatch.UnsupportedVersion;

        if (!DefinitionVersionRange.TryParse(lower, upper, out var min, out var max) ||
            !DefinitionVersionRange.TryNumeric(installedVersion, out var installed))
            return SoftwareRuleMatch.UnsupportedVersion;

        bool matches = (min is null || (lower?.StartsWith('>') == true ? installed > min : installed >= min)) &&
            (max is null || (upper?.StartsWith('<') == true ? installed < max : installed <= max));
        return matches ? SoftwareRuleMatch.Match : SoftwareRuleMatch.NoMatch;
    }

    internal static bool TryParseSemVer(string version, out Version parsed)
    {
        parsed = null!;
        if (string.IsNullOrEmpty(version)) return false;
        int dashIndex = version.IndexOf('-');
        string cleanVersion = dashIndex > 0 ? version[..dashIndex] : version;
        string[] parts = cleanVersion.Split('.');
        int major = 0, minor = 0, patch = 0;
        if (parts.Length > 0 && !int.TryParse(parts[0], out major)) return false;
        if (parts.Length > 1 && !int.TryParse(parts[1], out minor)) return false;
        if (parts.Length > 2 && !int.TryParse(parts[2], out patch)) return false;
        parsed = new Version(major, minor, patch);
        return true;
    }
}
