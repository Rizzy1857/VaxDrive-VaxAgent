using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace VaxDrive.Models;

public sealed class ScanResult
{
    [JsonPropertyName("schema_version")]
    public int EvidenceSchemaVersion { get; set; } = 2;

    [JsonPropertyName("collector_version")]
    public string CollectorVersion { get; set; } = string.Empty;

    [JsonPropertyName("scan_id")]
    public string ScanId { get; set; } = Guid.NewGuid().ToString("D");

    [JsonPropertyName("device_fingerprint")]
    public string DeviceFingerprint { get; set; } = string.Empty;

    [JsonPropertyName("definitions_pack_version")]
    public string DefinitionsPackVersion { get; set; } = string.Empty;

    [JsonPropertyName("definitions_pack_generated")]
    public string DefinitionsPackGenerated { get; set; } = string.Empty;

    [JsonPropertyName("timestamp")]
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    [JsonPropertyName("os")]
    public string Os { get; set; } = string.Empty;

    [JsonPropertyName("firmware")]
    public FirmwareRecord Firmware { get; set; } = new FirmwareRecord();

    [JsonPropertyName("patch_level")]
    public string? PatchLevel { get; set; }

    [JsonPropertyName("findings")]
    public List<Finding> Findings { get; set; } = new List<Finding>();

    [JsonPropertyName("usb_anomalies")]
    public List<string> UsbAnomalies { get; set; } = new List<string>();

    [JsonPropertyName("open_ports")]
    public List<int> OpenPorts { get; set; } = new List<int>();

    [JsonPropertyName("plc_neighbors")]
    public List<PlcNeighbor> PlcNeighbors { get; set; } = new List<PlcNeighbor>();

    [JsonPropertyName("installed_software")]
    public List<SoftwareEntry> InstalledSoftware { get; set; } = new List<SoftwareEntry>();

    [JsonPropertyName("services")]
    public List<ServiceEntry> Services { get; set; } = new List<ServiceEntry>();

    [JsonPropertyName("scheduled_tasks")]
    public List<ScheduledTaskEntry> ScheduledTasks { get; set; } = new List<ScheduledTaskEntry>();

    [JsonPropertyName("module_outcomes")]
    public List<ModuleOutcome> ModuleOutcomes { get; set; } = new List<ModuleOutcome>();

    [JsonPropertyName("scan_completeness")]
    public string ScanCompleteness { get; set; } = "100%";

    [JsonPropertyName("check_errors")]
    public Dictionary<string, string> CheckErrors { get; set; } = new Dictionary<string, string>();
}

public sealed class ModuleOutcome
{
    [JsonPropertyName("module")]
    public string Module { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("duration_ms")]
    public long DurationMilliseconds { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }
}
