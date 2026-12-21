using System.IO;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class UsbSafetyTests
{
    [Theory]
    [InlineData(0, 0, false, "rescan passed")]
    [InlineData(0, 1, false, "rescan failed")]
    [InlineData(2, 0, false, "unconfirmed")]
    [InlineData(0, 0, true, "changed")]
    public async Task DetectionAlwaysBlocksAndRecordsOutcome(int remediation, int verification, bool swap, string expected)
    {
        var media = new DockMedia("E:\\", "test-volume");
        bool held = false;
        int scans = 0;
        string? recorded = null;
        var gate = new UsbMalwareGate([new("ClamAV", (path, _) =>
        {
            Assert.Equal(scans == 0 ? media.Root : media.VolumePath, path);
            return Task.FromResult(scans++ == 0 ? 1 : verification);
        })], _ => !held || !swap)
        {
            RecordDetection = (_, _) => held = true,
            Remediate = (path, _) =>
            {
                Assert.True(held);
                Assert.False(swap);
                Assert.Equal(media.VolumePath, path);
                return Task.FromResult(remediation);
            }
        };
        var failure = await gate.RunAsync(media, (_, _) => throw new InvalidOperationException(),
            CancellationToken.None, recordIsolation: (_, _, outcome) => recorded = outcome);
        Assert.Contains(expected, recorded);
        Assert.Contains(recorded!, failure);
        Assert.Equal(swap || remediation != 0 ? 1 : 2, scans);
    }

    [Fact]
    public void RefusesUnknownTruncatedOrSharedDisks()
    {
        var layout = new byte[48 + 4 * 144];
        BitConverter.TryWriteBytes(layout.AsSpan(4), 4);
        Assert.False(UsbEjection.IsSinglePartition(layout, 1));
        BitConverter.TryWriteBytes(layout.AsSpan(48 + 16), 4096L);
        BitConverter.TryWriteBytes(layout.AsSpan(48 + 24), 1);
        Assert.True(UsbEjection.IsSinglePartition(layout, 1));
        Assert.False(UsbEjection.IsSinglePartition(layout, 2));
        Assert.False(UsbEjection.IsSinglePartition(layout.AsSpan(0, 100), 1));
        BitConverter.TryWriteBytes(layout.AsSpan(48 + 144 + 16), 4096L);
        Assert.False(UsbEjection.IsSinglePartition(layout, 1));
    }

    [Fact]
    public async Task FailedHoldPreventsRemediation()
    {
        var gate = new UsbMalwareGate([new("ClamAV", (_, _) => Task.FromResult(1))], _ => true)
        {
            RecordDetection = (_, _) => throw new IOException("database unavailable"),
            Remediate = (_, _) => throw new InvalidOperationException()
        };
        await Assert.ThrowsAsync<IOException>(() => gate.RunAsync(new("E:\\", "test"),
            (_, _) => throw new InvalidOperationException(), CancellationToken.None,
            recordIsolation: (_, _, _) => throw new InvalidOperationException()));
    }

    [Theory]
    [InlineData(0, false, true, true, 1)]
    [InlineData(2, false, true, true, 3)]
    [InlineData(3, false, false, false, 3)]
    [InlineData(1, true, false, false, 1)]
    [InlineData(0, false, false, false, 1)]
    public void EjectionNeedsOriginalVolumeAndConfirmedRemoval(int busy, bool swap, bool gone, bool success, int attempts)
    {
        int calls = 0;
        string? current = "fake-volume";
        Assert.Equal(success, UsbEjection.TryRequest(current, () => current, volume =>
        {
            Assert.Equal("fake-volume", volume);
            if (++calls <= busy)
            {
                if (swap) current = "replacement";
                return false;
            }
            if (gone) current = null;
            return true;
        }, () => { }));
        Assert.Equal(attempts, calls);
    }
}
