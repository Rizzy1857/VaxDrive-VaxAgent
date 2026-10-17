using System.Text.Json.Serialization;

namespace VaxDrive.Models;

public sealed class ServiceEntry
{
    [JsonPropertyName("name")]
    public string Name { get; init; } = string.Empty;
    [JsonPropertyName("state")]
    public string State { get; init; } = string.Empty;
    [JsonPropertyName("start_mode")]
    public string StartMode { get; init; } = string.Empty;
    [JsonPropertyName("path_name")]
    public string PathName { get; init; } = string.Empty;
}
