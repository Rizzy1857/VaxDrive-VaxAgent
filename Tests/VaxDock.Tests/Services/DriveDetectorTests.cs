using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class DriveDetectorTests
{
    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 0)]
    public async Task InsertionAndReinsertionRespectPilotMode(bool pilotEnabled, int expectedImports)
    {
        var volume = new DockMedia(@"E:\", @"\\?\Volume{fixture}\");
        DockMedia? connected = null;
        var imports = new List<DockMedia>();
        var messages = new List<string>();
        using var detector = new DriveDetector(() => connected, (media, _) =>
        {
            imports.Add(media);
            return Task.CompletedTask;
        }, pilotEnabled);
        detector.UsbStatusChanged += messages.Add;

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
        if (pilotEnabled)
            Assert.Equal(2, messages.Count(message => message.Contains("Open Update USB")));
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
