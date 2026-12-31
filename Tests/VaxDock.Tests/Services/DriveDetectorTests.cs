using VaxDrive.VaxDock.Services;
using Xunit;
using System.IO;

namespace VaxDock.Tests.Services;

public sealed class DriveDetectorTests
{
    [Fact]
    public void WindowsDiscoveryIgnoresSimulatedMediaDirectory()
    {
        var fixtureRoot = Directory.CreateTempSubdirectory("vaxdrive-media-");
        var simulatedMedia = fixtureRoot.CreateSubdirectory("VAXDRIVE");
        try
        {
            Assert.DoesNotContain(DockMedia.FindAll(), media =>
                string.Equals(Path.TrimEndingDirectorySeparator(media.Root), simulatedMedia.FullName,
                    StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            simulatedMedia.Delete();
            fixtureRoot.Delete();
        }
    }

    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 0)]
    public async Task InsertionAndReinsertionRespectPilotMode(bool pilotEnabled, int expectedImports)
    {
        var volume = new DockMedia(@"E:\", @"\\?\Volume{fixture}\");
        DockMedia? connected = null;
        var imports = new List<DockMedia>();
        var messages = new List<string>();
        int pilotArrivals = 0;
        using var detector = new DriveDetector(() => connected, (media, _) =>
        {
            imports.Add(media);
            return Task.CompletedTask;
        }, pilotEnabled);
        detector.UsbStatusChanged += messages.Add;
        detector.PilotMediaDetected += () => pilotArrivals++;

        await detector.PollOnceAsync(CancellationToken.None);
        connected = volume;
        await detector.PollOnceAsync(CancellationToken.None);
        await detector.PollOnceAsync(CancellationToken.None);
        connected = null;
        await detector.PollOnceAsync(CancellationToken.None);
        connected = volume;
        await detector.PollOnceAsync(CancellationToken.None);

        Assert.Equal(expectedImports, imports.Count);
        Assert.Contains("No VAXDRIVE USB connected.", messages);
        Assert.Equal(pilotEnabled ? 2 : 0, pilotArrivals);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task NewConnectionInvalidatesPreviousConfirmationEvenBetweenPolls(bool confirmed, bool sameVolume)
    {
        var connected = new DockMedia(@"E:\", @"\\?\Volume{first}\");
        using var detector = new DriveDetector(() => connected, (_, _) => throw new InvalidOperationException(),
            usbPilotEnabled: true);
        int arrivals = 0;
        detector.PilotMediaDetected += () => arrivals++;
        await detector.PollOnceAsync(CancellationToken.None);
        if (confirmed) detector.RemovalConfirmed();
        if (!sameVolume) connected = connected with { VolumePath = @"\\?\Volume{second}\" };
        await detector.PollOnceAsync(CancellationToken.None);
        await detector.PollOnceAsync(CancellationToken.None);
        Assert.Equal(confirmed || !sameVolume ? 2 : 1, arrivals);
    }

    [Fact]
    public async Task ReplacementAtSameDriveLetterIsObservedAsNewMedia()
    {
        var connected = new DockMedia(@"E:\", @"\\?\Volume{first}\");
        var imports = new List<DockMedia>();
        using var detector = new DriveDetector(() => connected, (media, _) =>
        {
            imports.Add(media);
            return Task.CompletedTask;
        }, usbPilotEnabled: false);

        await detector.PollOnceAsync(CancellationToken.None);
        connected = connected with { VolumePath = @"\\?\Volume{replacement}\" };
        await detector.PollOnceAsync(CancellationToken.None);

        Assert.Equal(2, imports.Count);
        Assert.Equal(imports[0].Root, imports[1].Root);
        Assert.NotEqual(imports[0].VolumePath, imports[1].VolumePath);
    }
}
