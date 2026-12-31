using VaxDrive.Models;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxAgent;
using Xunit;

namespace VaxAgent.Tests;

public sealed class ScanCompletionTests
{
    private static readonly UsbRemovalResult Ejected = new(UsbRemovalStatus.Confirmed, "Windows safe removal");
    private static readonly UsbRemovalResult Busy = new(UsbRemovalStatus.Busy, "Windows eject request", 23, 6);
    private static ScanResult Complete() => new() { ModuleOutcomes = [new() { Status = "succeeded" }] };

    [Theory]
    [InlineData("failed")]
    [InlineData("timed_out")]
    [InlineData("not_run")]
    public void PartialResultsNeverClaimAllChecksCompleted(string status)
    {
        var scan = Complete();
        scan.ModuleOutcomes.Add(new() { Status = status });
        var screen = ScanCompletion.Saved(scan, Ejected);
        Assert.True(screen.Warning);
        Assert.Contains("incomplete", screen.Title);
        Assert.Contains("1 of 2", screen.Details);
        Assert.Contains("safely remove", screen.Details);
    }

    [Fact]
    public void RetryOnlyRequestsRemovalAndAcknowledgesFinalConfirmation()
    {
        int calls = 0;
        var dialogs = new List<ScanCompletion>();
        int code = ScanCompletion.Finish(Complete(), () => ++calls == 1 ? Busy : Ejected, d =>
        {
            dialogs.Add(d);
            return true;
        });
        Assert.Equal(0, code);
        Assert.Equal(2, calls);
        Assert.Equal(2, dialogs.Count);
        Assert.True(dialogs[0].CanRetry);
        Assert.Contains("Ejection unconfirmed", dialogs[0].Title);
        Assert.Equal("Scan complete", dialogs[1].Title);
        Assert.Contains("Keep the USB connected", dialogs[0].Details);
        Assert.False(dialogs[1].CanRetry);
        Assert.False(dialogs[1].Warning);
        Assert.Contains("safely remove", dialogs[1].Details);
    }

    [Theory]
    [InlineData("Busy", true)]
    [InlineData("Unsupported", false)]
    [InlineData("Denied", false)]
    [InlineData("Changed", false)]
    [InlineData("Unconfirmed", false)]
    [InlineData("Failed", false)]
    public void SavedWithUnconfirmedRemovalUsesSeparateExitCode(string status, bool retry)
    {
        int calls = 0;
        UsbRemovalResult TryEject() => new(Enum.Parse<UsbRemovalStatus>(status), "step");
        Assert.Equal(3, ScanCompletion.Finish(Complete(), TryEject, d =>
        {
            calls++;
            Assert.True(d.Warning);
            Assert.False(d.Failed);
            Assert.Equal(retry, d.CanRetry);
            Assert.Contains("unconfirmed", d.Title);
            Assert.StartsWith(TryEject().Message, d.Details);
            Assert.Contains("saved and verified", d.Details);
            Assert.DoesNotContain("safely remove", d.Details);
            return false;
        }));
        Assert.Equal(1, calls);
        Assert.Equal(3, ScanCompletion.Finish(Complete(), TryEject, null));
    }

    [Fact]
    public void InteractiveFailuresPreserveFilesAndAvoidSensitiveDetails()
    {
        var screen = ScanCompletion.Failure(new IOException("secret file name"));
        Assert.True(screen.Failed);
        Assert.False(screen.CanRetry);
        Assert.DoesNotContain("secret", screen.Details);
        Assert.Contains("No automatic ejection", screen.Details);
        Assert.Contains("expired", ScanCompletion.Failure(new InvalidDataException("Signed USB visit expired.")).Details);
        Assert.Equal(ScanCompletion.MediaRequired, ScanCompletion.Failure(new IOException(ScanCompletion.MediaRequired)).Details);
        Assert.Contains("canceled", ScanCompletion.Failure(new OperationCanceledException()).Details);
    }

    [Fact]
    public void BusyAndIncompleteScanShowsBothWarningsEvenWhenAllModulesReportedSuccess()
    {
        var scan = Complete();
        scan.CheckErrors["check"] = "technical detail";
        var screen = ScanCompletion.Saved(scan, Busy);
        Assert.True(screen.Warning);
        Assert.True(screen.CanRetry);
        Assert.Contains("Ejection unconfirmed", screen.Title);
        Assert.Contains("incomplete", screen.Details);
        Assert.Contains("Do not repeat", screen.Details);
        Assert.DoesNotContain("technical detail", screen.Details);
    }

    [Fact]
    public void MissingOutcomesCannotClaimCompletedChecks()
    {
        var screen = ScanCompletion.Saved(new ScanResult(), Ejected);
        Assert.True(screen.Warning);
        Assert.Contains("incomplete", screen.Title);
        Assert.Contains("unavailable", screen.Details);
        Assert.Contains("safely remove", screen.Details);
    }

    [Theory]
    [InlineData("Visit", "assignment")]
    [InlineData("Screening", "Do not open files")]
    [InlineData("Definitions", "definitions")]
    [InlineData("Collection", "workstation checks")]
    [InlineData("Publication", "Do not repeat")]
    public void StoppedScanGuidanceNamesTheStepWithoutDisclosingPrivateData(string stage, string guidance)
    {
        var screen = ScanCompletion.Failure(new IOException("private file named expired.txt"), Enum.Parse<ScanStage>(stage));
        Assert.True(screen.Failed);
        Assert.False(screen.CanRetry);
        Assert.Contains(guidance, screen.Details);
        Assert.DoesNotContain("private", screen.Details);
        Assert.DoesNotContain("safely remove", screen.Details);
    }
}
