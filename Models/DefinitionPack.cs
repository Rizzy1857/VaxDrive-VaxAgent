using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace VaxDrive.Models;

public sealed class DefinitionPack
{
    [JsonPropertyName("schema_version")]
    public int SchemaVersion { get; set; } = 1;

    [JsonPropertyName("sequence")]
    public long Sequence { get; set; }

    [JsonPropertyName("publisher_key_id")]
    public string PublisherKeyId { get; set; } = string.Empty;

    [JsonPropertyName("expires_at")]
    public string ExpiresAt { get; set; } = string.Empty;

    [JsonPropertyName("published_by")]
    public string? PublishedBy { get; set; }

    [JsonPropertyName("pack_version")]
    public string PackVersion { get; set; } = string.Empty;

    [JsonPropertyName("generated")]
    public string Generated { get; set; } = string.Empty;

    [JsonPropertyName("signature")]
    public string Signature { get; set; } = string.Empty;

    [JsonPropertyName("software_cve_rules")]
    public List<SoftwareCveRule> SoftwareCveRules { get; set; } = new List<SoftwareCveRule>();

    [JsonPropertyName("remediation_cards")]
    public List<RemediationCard> RemediationCards { get; set; } = new List<RemediationCard>();

    [JsonPropertyName("usb_allowlist")]
    public List<UsbAllowlistEntry> UsbAllowlist { get; set; } = new List<UsbAllowlistEntry>();

    [JsonPropertyName("process_iocs")]
    public List<ProcessIoc> ProcessIocs { get; set; } = new List<ProcessIoc>();
}

public sealed class SoftwareCveRule
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = string.Empty;

    [JsonPropertyName("component")]
    public string Component { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("remediation_id")]
    public string RemediationId { get; set; } = string.Empty;

    [JsonPropertyName("candidate_options")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public RuleMatch[]? CandidateOptions { get; set; }

    [JsonPropertyName("candidate_diagnostics")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string[]? CandidateDiagnostics { get; set; }

    [JsonPropertyName("candidate_parser_version")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? CandidateParserVersion { get; set; }

    [JsonPropertyName("candidate_cna_digest")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CandidateCnaDigest { get; set; }

    [JsonPropertyName("candidate_sources")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string[]? CandidateSources { get; set; }

    [JsonPropertyName("advisory_url")]
    public string? AdvisoryUrl { get; set; }

    [JsonPropertyName("review_notes")]
    public string? ReviewNotes { get; set; }

    [JsonPropertyName("match")]
    public RuleMatch Match { get; set; } = new RuleMatch();
}

public sealed class RuleMatch
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty; // os_feature, missing_patch, installed_software

    [JsonPropertyName("candidate_origin")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CandidateOrigin { get; set; }

    [JsonPropertyName("candidate_vendor")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? CandidateVendor { get; set; }

    [JsonPropertyName("version_scheme")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? VersionScheme { get; set; }

    [JsonPropertyName("feature")]
    public string? Feature { get; set; }

    [JsonPropertyName("kb")]
    public string? Kb { get; set; }

    [JsonPropertyName("software_name")]
    public string? SoftwareName { get; set; }

    [JsonPropertyName("min_version")]
    public string? MinVersion { get; set; }

    [JsonPropertyName("max_version")]
    public string? MaxVersion { get; set; }
}

public sealed class RemediationStep
{
    [JsonPropertyName("step_number")]
    public int StepNumber { get; set; }

    [JsonPropertyName("text")]
    public string Text { get; set; } = string.Empty;
}

public sealed class RemediationCard
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("title")]
    public string Title { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty; // PatchAvailable, VendorAdvisory, IsolationRecommended, UnsupportedSoftware

    [JsonPropertyName("steps")]
    public List<RemediationStep> Steps { get; set; } = new List<RemediationStep>();
}

public sealed class UsbAllowlistEntry
{
    [JsonPropertyName("vid")]
    public string Vid { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;
}

public sealed class ProcessIoc
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("severity")]
    public string Severity { get; set; } = string.Empty;
}
