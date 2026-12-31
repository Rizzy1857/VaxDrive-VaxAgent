using System.IO;
using VaxDrive.Shared.Usb;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class UsbRemovalTests
{
    private sealed class Platform : IUsbRemovalPlatform
    {
        public UsbRemovalTarget Target = new(2, 1, "disk", "usb", 30);
        public int Requests, Observations, Busy;
        public UsbRemovalResult? Refusal;
        public Func<UsbRemovalObservation> Read = () => UsbRemovalObservation.Removed;
        public UsbRemovalTarget Resolve() => Target;

        public void Request(UsbRemovalTarget target)
        {
            Assert.Equal(Target, target);
            Requests++;
            if (Refusal is not null) throw new UsbRemovalException(Refusal);
            if (Busy-- > 0) throw new UsbRemovalException(WindowsUsbRemoval.Refusal(23, 6));
        }

        public UsbRemovalObservation Observe(UsbRemovalTarget target)
        {
            Observations++;
            return Read();
        }
    }

    [Theory]
    [InlineData(0, false, true, true, 1)]
    [InlineData(2, false, true, true, 3)]
    [InlineData(3, false, false, false, 3)]
    [InlineData(1, true, false, false, 1)]
    [InlineData(0, false, false, false, 1)]
    public void EjectionNeedsOriginalVolumeAndConfirmedRemoval(int busy, bool swap, bool gone, bool success, int attempts)
    {
        var p = new Platform { Busy = busy, Read = () => gone ? UsbRemovalObservation.Removed : UsbRemovalObservation.Pending };
        var session = new UsbEjection(p, _ =>
        {
            if (swap) p.Target = p.Target with { DiskId = "replacement" };
        });
        var result = session.Request();
        Assert.Equal(success, result.Confirmed);
        Assert.Equal(attempts, p.Requests);
        if (swap) Assert.Equal(UsbRemovalStatus.Changed, result.Status);
        if (busy >= 3) Assert.True(result.CanRetry);
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1000)]
    [InlineData(2, 3000)]
    [InlineData(9, 3000)]
    public void BusyDevicesGetBoundedBackoffBeforeAnOperatorRetry(int refusals, int totalDelay)
    {
        var delays = new List<int>();
        var platform = new Platform { Busy = refusals };
        var session = new UsbEjection(platform, delays.Add);
        var outcome = session.Request();
        Assert.Equal(totalDelay, delays.Sum());
        Assert.Equal(Math.Min(refusals + 1, 3), outcome.Attempts);
        Assert.Equal(outcome.Attempts, platform.Requests);
        Assert.Equal(refusals >= 3, outcome.CanRetry);
        if (refusals >= 2)
        {
            Assert.Equal(new[] { 1000, 2000 }, delays);
            Assert.Contains("3 attempts", outcome.Diagnostic);
        }
    }

    [Fact]
    public void DelayedConfirmationDoesNotSendAnotherRequest()
    {
        int delay = 5;
        var platform = new Platform { Read = () => delay-- > 0 ? UsbRemovalObservation.Pending : UsbRemovalObservation.Removed };
        var session = new UsbEjection(platform, _ => { });
        Assert.True(session.Request().Confirmed);
        Assert.True(session.Request().Confirmed);
        Assert.Equal(6, platform.Observations);
        Assert.Equal(1, platform.Requests);
    }

    [Theory]
    [InlineData("timeout")]
    [InlineData("swap")]
    [InlineData("io")]
    [InlineData("busy")]
    public void NoSecondRequestAfterAcceptanceEvenWhenConfirmationFails(string scenario)
    {
        var p = new Platform
        {
            Read = () => scenario switch
            {
                "swap" => UsbRemovalObservation.Changed,
                "io" => throw new IOException("unavailable"),
                "busy" => throw new UsbRemovalException(WindowsUsbRemoval.Refusal(23, 5)),
                _ => UsbRemovalObservation.Pending
            }
        };
        var eject = new UsbEjection(p, _ => { });
        var result = eject.Request();
        Assert.False(result.Confirmed);
        Assert.False(result.CanRetry);
        Assert.DoesNotContain("safely remove", result.Message);
        Assert.Same(result, eject.Request());
        Assert.Equal(1, p.Requests);
    }

    [Theory]
    [InlineData("unchanged", true)]
    [InlineData("disk", false)]
    [InlineData("partition", false)]
    [InlineData("diskId", false)]
    [InlineData("parent", false)]
    [InlineData("node", false)]
    public void ManualRetryBindsToOriginalDevice(string replacement, bool success)
    {
        var p = new Platform { Busy = 3 };
        var session = new UsbEjection(p, _ => { });
        Assert.True(session.Request().CanRetry);
        var old = p.Target;
        p.Target = replacement switch
        {
            "disk" => old with { Disk = 4 },
            "partition" => old with { Partition = 2 },
            "diskId" => old with { DiskId = "other" },
            "parent" => old with { UsbId = "other" },
            "node" => old with { UsbNode = 99 },
            _ => old
        };
        var result = session.Request();
        Assert.Equal(success, result.Confirmed);
        Assert.Equal(success ? 4 : 3, p.Requests);
        if (!success) Assert.Equal(UsbRemovalStatus.Changed, result.Status);
    }

    [Theory]
    [InlineData(23, 1, "Busy")]
    [InlineData(23, 5, "Busy")]
    [InlineData(23, 6, "Busy")]
    [InlineData(23, 7, "Failed")]
    [InlineData(51, 0, "Denied")]
    [InlineData(13, 0, "Changed")]
    [InlineData(99, 0, "Failed")]
    public void RefusalsNeverReportSafeRemoval(int code, int veto, string status)
    {
        var p = new Platform { Refusal = WindowsUsbRemoval.Refusal(code, veto) };
        var result = new UsbEjection(p, _ => { }).Request();
        Assert.Equal(status, result.Status.ToString());
        Assert.Equal(status == "Busy" ? 3 : 1, p.Requests);
        Assert.Equal(0, p.Observations);
        Assert.False(result.Confirmed);
        Assert.Contains($"code {code}", result.Diagnostic);
        Assert.Contains($"veto {veto}", result.Diagnostic);
    }

    [Theory]
    [InlineData(@"USBSTOR\Disk&Ven_SanDisk", @"USB\VID_0781&PID_5567\example", 4, true)]
    [InlineData(@"SCSI\Disk&Ven_Example", @"USB\VID_0000&PID_0010\example", 132, true)]
    [InlineData(@"USBSTOR\Disk&Ven_Example", @"USB\VID_0000&PID_0010&MI_00\example", 4, false)]
    [InlineData(@"USBSTOR\Disk&Ven_Example", @"USB\ROOT_HUB30\example", 4, false)]
    [InlineData(@"USBSTOR\Disk&Ven_Example", @"USB\VID_0000&PID_0010\example", 0, false)]
    [InlineData(@"SCSI\Disk&Ven_Example", @"PCI\VEN_0000", 4, false)]
    [InlineData(@"USBSTOR\CdRom&Ven_Example", @"USB\VID_0000&PID_0010\example", 4, false)]
    public void RefusesHubsUnknownTransportsAndCompositeDevices(string disk, string parent, uint caps, bool ok)
    {
        Assert.Equal(ok, WindowsUsbRemoval.IsDedicatedUsb(disk, parent, caps));
    }

    [Fact]
    public void DiagnosticLogSeparatesOperationAndOutcomeAndBoundsSize()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            string file = Path.Combine(dir.FullName, "usb-removal.log");
            File.WriteAllBytes(file, new byte[256 * 1024]);
            UsbRemovalLog.Append(dir.FullName, UsbOperation.Checkout, WindowsUsbRemoval.Refusal(23, 6));
            UsbRemovalLog.Append(dir.FullName, UsbOperation.Closure, new(UsbRemovalStatus.Confirmed, "confirmed"));
            string[] lines = File.ReadAllLines(file);
            Assert.Equal(2, lines.Length);
            Assert.Contains("Checkout Busy (Windows eject request, code 23, veto 6)", lines[0]);
            Assert.Contains("Closure Confirmed", lines[1]);
        }
        finally { dir.Delete(true); }
    }
}
