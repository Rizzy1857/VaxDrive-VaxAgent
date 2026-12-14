using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;
using VaxDrive.Models;

namespace VaxDrive.VaxDock.Services;

internal sealed record ValidatedScan(ScanResult Result, int SchemaVersion, string EnvelopeTrust);

internal static class ScanResultValidator
{
    internal const int MaximumPlaintextBytes = 8 * 1024 * 1024;
    private const int MaximumFindings = 5_000;
    private const int MaximumUsbObservations = 5_000;
    private const int MaximumOpenPorts = 65_536;
    private const int MaximumLegacyPlcNeighbors = 512;
    private const int MaximumCheckErrors = 128;
    private const int MaximumInventoryItems = 50_000;
    private const int MaximumModuleOutcomes = 128;
    private const int MaximumShortString = 512;
    private const int MaximumErrorString = 4_096;

    internal static ValidatedScan DeserializeAndValidate(byte[] jsonBytes, DateTimeOffset nowUtc)
    {
        if (jsonBytes.Length == 0 || jsonBytes.Length > MaximumPlaintextBytes)
        {
            throw new InvalidDataException("Evidence plaintext size is outside the accepted bounds.");
        }

        using JsonDocument document = JsonDocument.Parse(jsonBytes, new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 32
        });

        JsonElement root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("Evidence root must be a JSON object.");
        }
        ValidateNoDuplicateProperties(root);

        int schemaVersion = 0;
        if (root.TryGetProperty("schema_version", out JsonElement schemaElement))
        {
            if (schemaElement.ValueKind != JsonValueKind.Number || !schemaElement.TryGetInt32(out schemaVersion))
            {
                throw new InvalidDataException("schema_version must be an integer.");
            }
        }

        if (schemaVersion is < 0 or > 2)
        {
            throw new InvalidDataException($"Unsupported evidence schema version: {schemaVersion}.");
        }

        string scanId = RequiredString(root, "scan_id", 64);
        if (!Guid.TryParse(scanId, out _))
        {
            throw new InvalidDataException("scan_id must be a GUID.");
        }

        string fingerprint = RequiredString(root, "device_fingerprint", 128);
        if (fingerprint.Length < 8)
        {
            throw new InvalidDataException("device_fingerprint is too short.");
        }

        string timestampText = RequiredString(root, "timestamp", 64);
        if (!DateTimeOffset.TryParse(timestampText, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTimeOffset timestamp))
        {
            throw new InvalidDataException("timestamp is not a valid round-trip timestamp.");
        }

        if (timestamp < new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero) || timestamp > nowUtc.AddDays(1))
        {
            throw new InvalidDataException("timestamp is outside the accepted range.");
        }

        RequiredString(root, "scan_completeness", 32);
        RequirePropertyKind(root, "check_errors", JsonValueKind.Object);
        if (schemaVersion == 2)
        {
            RequirePropertyKind(root, "installed_software", JsonValueKind.Array);
            RequirePropertyKind(root, "services", JsonValueKind.Array);
            RequirePropertyKind(root, "scheduled_tasks", JsonValueKind.Array);
            RequirePropertyKind(root, "module_outcomes", JsonValueKind.Array);
        }

        ScanResult result = JsonSerializer.Deserialize<ScanResult>(jsonBytes, new JsonSerializerOptions
        {
            MaxDepth = 32,
            PropertyNameCaseInsensitive = false
        }) ?? throw new InvalidDataException("Evidence could not be deserialized.");

        result.EvidenceSchemaVersion = schemaVersion;
        ValidateResultBounds(result);

        return new ValidatedScan(result, schemaVersion, "legacy-self-keyed-vax1");
    }

    private static void ValidateResultBounds(ScanResult result)
    {
        ValidateString(result.ScanId, nameof(result.ScanId), 64, required: true);
        ValidateString(result.DeviceFingerprint, nameof(result.DeviceFingerprint), 128, required: true);
        ValidateString(result.CollectorVersion, nameof(result.CollectorVersion), 128, required: false);
        ValidateString(result.DefinitionsPackVersion, nameof(result.DefinitionsPackVersion), 128, required: false);
        ValidateString(result.DefinitionsPackGenerated, nameof(result.DefinitionsPackGenerated), 64, required: false);
        ValidateString(result.Os, nameof(result.Os), MaximumShortString, required: false);
        ValidateString(result.PatchLevel, nameof(result.PatchLevel), MaximumShortString, required: false);
        ValidateString(result.ScanCompleteness, nameof(result.ScanCompleteness), 32, required: true);

        ValidateCollection(result.Findings, nameof(result.Findings), MaximumFindings);
        foreach (Finding finding in result.Findings)
        {
            ValidateString(finding.Id, "finding.id", 128, required: true);
            ValidateString(finding.Severity, "finding.severity", 32, required: true);
            ValidateString(finding.Component, "finding.component", MaximumShortString, required: true);
            ValidateString(finding.Status, "finding.status", 64, required: true);
            ValidateString(finding.RemediationId, "finding.remediation_id", 128, required: false);
        }

        ValidateCollection(result.UsbAnomalies, nameof(result.UsbAnomalies), MaximumUsbObservations);
        foreach (string observation in result.UsbAnomalies)
        {
            ValidateString(observation, "usb_anomalies[]", MaximumErrorString, required: true);
        }

        ValidateCollection(result.OpenPorts, nameof(result.OpenPorts), MaximumOpenPorts);
        foreach (int port in result.OpenPorts)
        {
            if (port is < 0 or > 65_535) throw new InvalidDataException("open_ports contains an invalid port.");
        }

        ValidateCollection(result.PlcNeighbors, nameof(result.PlcNeighbors), MaximumLegacyPlcNeighbors);
        foreach (PlcNeighbor neighbor in result.PlcNeighbors)
        {
            ValidateString(neighbor.Ip, "plc_neighbors[].ip", 64, required: true);
            ValidateString(neighbor.Banner, "plc_neighbors[].banner", MaximumShortString, required: false);
        }

        ValidateCollection(result.InstalledSoftware, nameof(result.InstalledSoftware), MaximumInventoryItems);
        foreach (SoftwareEntry software in result.InstalledSoftware)
        {
            ValidateString(software.DisplayName, "installed_software[].display_name", MaximumShortString, required: true);
            ValidateString(software.DisplayVersion, "installed_software[].display_version", 128, required: false);
            ValidateString(software.Publisher, "installed_software[].publisher", MaximumShortString, required: false);
            ValidateString(software.InstallDate, "installed_software[].install_date", 64, required: false);
        }

        ValidateCollection(result.Services, nameof(result.Services), MaximumInventoryItems);
        foreach (ServiceEntry service in result.Services)
        {
            ValidateString(service.Name, "services[].name", MaximumShortString, required: true);
            ValidateString(service.State, "services[].state", 64, required: false);
            ValidateString(service.StartMode, "services[].start_mode", 64, required: false);
            ValidateString(service.PathName, "services[].path_name", MaximumErrorString, required: false);
        }

        ValidateCollection(result.ScheduledTasks, nameof(result.ScheduledTasks), MaximumInventoryItems);
        foreach (ScheduledTaskEntry task in result.ScheduledTasks)
        {
            ValidateString(task.TaskName, "scheduled_tasks[].task_name", MaximumShortString, required: true);
            ValidateString(task.RunAsUser, "scheduled_tasks[].run_as_user", MaximumShortString, required: false);
            ValidateString(task.Command, "scheduled_tasks[].command", MaximumErrorString, required: false);
        }

        ValidateCollection(result.ModuleOutcomes, nameof(result.ModuleOutcomes), MaximumModuleOutcomes);
        foreach (ModuleOutcome outcome in result.ModuleOutcomes)
        {
            ValidateString(outcome.Module, "module_outcomes[].module", 128, required: true);
            if (outcome.Status is not ("succeeded" or "failed" or "timed_out" or "not_run"))
                throw new InvalidDataException("module_outcomes contains an invalid status.");
            if (outcome.DurationMilliseconds < 0)
                throw new InvalidDataException("module_outcomes contains a negative duration.");
            ValidateString(outcome.Error, "module_outcomes[].error", MaximumErrorString, required: false);
        }

        if (result.CheckErrors == null || result.CheckErrors.Count > MaximumCheckErrors)
        {
            throw new InvalidDataException($"check_errors exceeds {MaximumCheckErrors} entries or is null.");
        }

        foreach (KeyValuePair<string, string> error in result.CheckErrors)
        {
            ValidateString(error.Key, "check_errors key", 128, required: true);
            ValidateString(error.Value, "check_errors value", MaximumErrorString, required: true);
        }
    }

    private static string RequiredString(JsonElement root, string propertyName, int maximumLength)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement property) || property.ValueKind != JsonValueKind.String)
        {
            throw new InvalidDataException($"Required string property '{propertyName}' is missing or invalid.");
        }

        string value = property.GetString() ?? string.Empty;
        ValidateString(value, propertyName, maximumLength, required: true);
        return value;
    }

    private static void RequirePropertyKind(JsonElement root, string propertyName, JsonValueKind expectedKind)
    {
        if (!root.TryGetProperty(propertyName, out JsonElement property) || property.ValueKind != expectedKind)
        {
            throw new InvalidDataException($"Required property '{propertyName}' is missing or invalid.");
        }
    }

    private static void ValidateCollection<T>(ICollection<T>? collection, string name, int maximumCount)
    {
        if (collection == null || collection.Count > maximumCount || collection.Any(item => item is null))
        {
            throw new InvalidDataException($"{name} exceeds {maximumCount} entries or is null.");
        }
    }

    private static void ValidateString(string? value, string name, int maximumLength, bool required)
    {
        if (value == null || (required && string.IsNullOrWhiteSpace(value)))
        {
            throw new InvalidDataException($"{name} is required.");
        }

        if (value.Length > maximumLength)
        {
            throw new InvalidDataException($"{name} exceeds {maximumLength} characters.");
        }
    }

    private static void ValidateNoDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty property in element.EnumerateObject())
            {
                if (!names.Add(property.Name))
                {
                    throw new InvalidDataException($"Duplicate JSON property is not allowed: {property.Name}.");
                }

                ValidateNoDuplicateProperties(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in element.EnumerateArray())
            {
                ValidateNoDuplicateProperties(item);
            }
        }
    }
}
