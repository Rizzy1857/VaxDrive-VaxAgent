using System;
using System.Text.RegularExpressions;

namespace VaxDrive.Models;

internal static class DefinitionVersionRange
{
    internal static bool TryParse(string? lower, string? upper, out Version? min, out Version? max)
    {
        min = max = null;
        if (!TryBound(lower, '>', out min) || !TryBound(upper, '<', out max) || (min is null && max is null))
            return false;
        return min is null || max is null || min < max ||
            (min == max && lower?.StartsWith('>') != true && upper?.StartsWith('<') != true);
    }

    private static bool TryBound(string? text, char exclusivePrefix, out Version? version)
    {
        version = null;
        if (string.IsNullOrEmpty(text)) return true;
        return TryNumeric(text.StartsWith(exclusivePrefix) ? text[1..] : text, out version);
    }

    internal static bool TryNumeric(string text, out Version? version)
    {
        version = null;
        if (!Regex.IsMatch(text, @"\A[0-9]{1,10}(\.[0-9]{1,10}){1,3}\z") ||
            !Version.TryParse(text, out var parsed))
            return false;
        version = new Version(parsed.Major, parsed.Minor, Math.Max(0, parsed.Build), Math.Max(0, parsed.Revision));
        return true;
    }
}
