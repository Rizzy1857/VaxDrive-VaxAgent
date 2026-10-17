using System.Text.Json.Serialization;

namespace VaxDrive.Models;

public sealed class ScheduledTaskEntry
{
    [JsonPropertyName("task_name")]
    public string TaskName { get; init; } = string.Empty;
    [JsonPropertyName("run_as_user")]
    public string RunAsUser { get; init; } = string.Empty;
    [JsonPropertyName("command")]
    public string Command { get; init; } = string.Empty;
}
