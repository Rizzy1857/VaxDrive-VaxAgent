using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;
using VaxDrive.Models;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Tests.Services;

public sealed class ScanResultValidatorTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 29, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void DeserializeAndValidate_CurrentSchema_ReturnsLegacyEnvelopeTrust()
    {
        byte[] json = ValidEvidence();

        ValidatedScan validated = ScanResultValidator.DeserializeAndValidate(json, Now);

        Assert.Equal(1, validated.SchemaVersion);
        Assert.Equal("legacy-self-keyed-vax1", validated.EnvelopeTrust);
        Assert.Equal("0011223344556677", validated.Result.DeviceFingerprint);
    }

    [Fact]
    public void DeserializeAndValidate_MissingSchema_UsesExplicitLegacyVersion()
    {
        JsonObject document = JsonNode.Parse(ValidEvidence())!.AsObject();
        document.Remove("schema_version");

        ValidatedScan validated = ScanResultValidator.DeserializeAndValidate(
            Encoding.UTF8.GetBytes(document.ToJsonString()),
            Now);

        Assert.Equal(0, validated.SchemaVersion);
        Assert.Equal(0, validated.Result.EvidenceSchemaVersion);
        Assert.Equal("legacy-self-keyed-vax1", validated.EnvelopeTrust);
    }

    [Fact]
    public void DeserializeAndValidate_MissingScanId_IsRejectedBeforeDefaultsApply()
    {
        JsonObject document = JsonNode.Parse(ValidEvidence())!.AsObject();
        document.Remove("scan_id");

        Assert.Throws<InvalidDataException>(() => ScanResultValidator.DeserializeAndValidate(
            Encoding.UTF8.GetBytes(document.ToJsonString()),
            Now));
    }

    [Fact]
    public void DeserializeAndValidate_UnsupportedSchema_IsRejected()
    {
        JsonObject document = JsonNode.Parse(ValidEvidence())!.AsObject();
        document["schema_version"] = 99;

        Assert.Throws<InvalidDataException>(() => ScanResultValidator.DeserializeAndValidate(
            Encoding.UTF8.GetBytes(document.ToJsonString()),
            Now));
    }

    [Fact]
    public void DeserializeAndValidate_ExcessiveFindings_AreRejected()
    {
        var result = CreateResult();
        for (int i = 0; i < 5_001; i++)
        {
            result.Findings.Add(new Finding
            {
                Id = "CVE-TEST-" + i,
                Severity = "LOW",
                Component = "fixture",
                Status = "REVIEW"
            });
        }

        Assert.Throws<InvalidDataException>(() => ScanResultValidator.DeserializeAndValidate(
            JsonSerializer.SerializeToUtf8Bytes(result),
            Now));
    }

    [Fact]
    public void DeserializeAndValidate_SchemaTwoRetainsInventoryAndOutcomes()
    {
        var result = CreateResult();
        result.EvidenceSchemaVersion = 2;
        result.InstalledSoftware.Add(new SoftwareEntry { DisplayName = "Fixture App", DisplayVersion = "1.2.3" });
        result.Services.Add(new ServiceEntry { Name = "FixtureService", State = "Running" });
        result.ScheduledTasks.Add(new ScheduledTaskEntry { TaskName = "FixtureTask", Command = "fixture.exe" });
        result.ModuleOutcomes.Add(new ModuleOutcome { Module = "Fixture", Status = "succeeded", DurationMilliseconds = 12 });

        ValidatedScan validated = ScanResultValidator.DeserializeAndValidate(
            JsonSerializer.SerializeToUtf8Bytes(result),
            Now);

        Assert.Equal(2, validated.SchemaVersion);
        Assert.Single(validated.Result.InstalledSoftware);
        Assert.Single(validated.Result.Services);
        Assert.Single(validated.Result.ScheduledTasks);
        Assert.Single(validated.Result.ModuleOutcomes);
    }

    private static byte[] ValidEvidence() => JsonSerializer.SerializeToUtf8Bytes(CreateResult());

    private static ScanResult CreateResult()
    {
        return new ScanResult
        {
            EvidenceSchemaVersion = 1,
            CollectorVersion = "1.0.0",
            ScanId = "11111111-2222-3333-4444-555555555555",
            DeviceFingerprint = "0011223344556677",
            Timestamp = Now.UtcDateTime,
            Os = "Windows fixture",
            ScanCompleteness = "100%",
            CheckErrors = new Dictionary<string, string>()
        };
    }
}
