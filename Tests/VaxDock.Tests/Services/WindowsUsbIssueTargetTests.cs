using System.IO;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class WindowsUsbIssueTargetTests
{
    [Fact]
    public void WindowsPublishesOnlyNewFilesAndRejectsUnexpectedContent()
    {
        var fixture = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, $"publication-{Guid.NewGuid():N}"));
        try
        {
            string root = Path.GetPathRoot(fixture.FullName)!;
            string volume = Path.Combine(DockMedia.GetVolumePath(root)!, Path.GetRelativePath(root, fixture.FullName));
            foreach (string folder in new[] { "identity", "definitions", "verification", "results" })
                fixture.CreateSubdirectory(folder);
            File.WriteAllBytes(Path.Combine(volume, "identity", "registration.cert"), [1]);
            Assert.Throws<InvalidDataException>(() => WindowsUsbIssueTarget.VerifyLayout(volume));
            File.WriteAllBytes(Path.Combine(volume, "definitions", "definitions.enc"), [2]);
            WindowsUsbIssueTarget.VerifyLayout(volume);
            foreach (string metadata in new[] { "System Volume Information", ".Spotlight-V100", ".fseventsd" })
                fixture.CreateSubdirectory(metadata);
            WindowsUsbIssueTarget.VerifyLayout(volume);
            string unexpected = Path.Combine(volume, "unexpected.txt");
            File.WriteAllBytes(unexpected, [0]);
            Assert.Throws<InvalidDataException>(() => WindowsUsbIssueTarget.VerifyLayout(volume));
            File.Delete(unexpected);
            string nested = Path.Combine(volume, "definitions", ".fseventsd");
            Directory.CreateDirectory(nested);
            Assert.Throws<InvalidDataException>(() => WindowsUsbIssueTarget.VerifyLayout(volume));
            Directory.Delete(nested);
            WindowsUsbIssueTarget.WriteNewFile(volume, "manifest.json", [3, 4]);
            WindowsUsbIssueTarget.WriteNewFile(volume, "manifest.sig", [5, 6]);
            Assert.Throws<IOException>(() => WindowsUsbIssueTarget.WriteNewFile(volume, "manifest.json", [7]));
            Assert.Throws<InvalidDataException>(() => WindowsUsbIssueTarget.WriteNewFile(volume, "../result", [8]));
            WindowsUsbIssueTarget.VerifyLayout(volume);
            Assert.Equal(new byte[] { 3, 4 }, File.ReadAllBytes(Path.Combine(volume, "verification", "manifest.json")));
            Assert.Equal(new byte[] { 5, 6 }, File.ReadAllBytes(Path.Combine(volume, "verification", "manifest.sig")));
            File.WriteAllBytes(Path.Combine(volume, "results", "pending.vax"), [9]);
            Assert.Throws<InvalidDataException>(() => WindowsUsbIssueTarget.VerifyLayout(volume));
            var target = new WindowsUsbIssueTarget(new DockMedia(fixture.FullName, volume));
            Assert.Throws<IOException>(() => target.ConfirmSelectionAndLayout());
        }
        finally
        {
            fixture.Delete(recursive: true);
        }
    }
}
