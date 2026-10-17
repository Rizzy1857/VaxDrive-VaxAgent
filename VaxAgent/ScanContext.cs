using System.Collections.Generic;
using System.Text.Json;
using VaxDrive.Models;

namespace VaxDrive.VaxAgent;

public sealed class ScanContext
{
    public ScanResult Result { get; private set; } = new ScanResult();
    public string DefinitionsPath { get; init; } = string.Empty;
    public string ResultsPath { get; init; } = string.Empty;
    public List<SoftwareEntry> InstalledSoftware => Result.InstalledSoftware;
    public List<ServiceEntry> Services => Result.Services;
    public List<ScheduledTaskEntry> ScheduledTasks => Result.ScheduledTasks;

    internal ScanContext CreateIsolatedSnapshot()
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(Result);
        return new ScanContext
        {
            DefinitionsPath = DefinitionsPath,
            ResultsPath = ResultsPath,
            Result = JsonSerializer.Deserialize<ScanResult>(json)
                ?? throw new JsonException("Could not create an isolated scan snapshot.")
        };
    }

    internal void Commit(ScanContext completed) => Result = completed.Result;
}
