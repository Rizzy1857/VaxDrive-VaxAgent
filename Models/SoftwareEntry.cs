using System.Text.Json.Serialization;

namespace VaxDrive.Models;

public sealed class SoftwareEntry
{
    [JsonPropertyName("display_name")]
    public string DisplayName { get; init; } = string.Empty;
    [JsonPropertyName("display_version")]
    public string DisplayVersion { get; init; } = string.Empty;
    [JsonPropertyName("publisher")]
    public string Publisher { get; init; } = string.Empty;
    [JsonPropertyName("install_date")]
    public string InstallDate { get; init; } = string.Empty;
}
