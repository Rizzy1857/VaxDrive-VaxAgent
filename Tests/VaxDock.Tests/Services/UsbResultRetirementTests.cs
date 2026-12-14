using System.IO;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class UsbResultRetirementTests
{
    [Fact]
    public void WindowsDeletesTheVerifiedHandleAndLeavesOtherFiles()
    {
        string directory = Path.Combine(AppContext.BaseDirectory, "retirement-fixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        string result = Path.Combine(directory, "result.vax");
        string neighbor = Path.Combine(directory, "neighbor.vax");
        try
        {
            File.WriteAllBytes(result, [1, 2, 3]);
            File.WriteAllBytes(neighbor, [4, 5, 6]);
            string root = Path.GetPathRoot(result)!;
            string volume = DockMedia.GetVolumePath(root)!;
            string exactPath = Path.Combine(volume, Path.GetRelativePath(root, result));
            using (var file = UsbResultRetirement.OpenVerifiedPath(exactPath))
            {
                Assert.NotNull(file);
                Assert.Equal(1, file.ReadByte());
                Assert.Throws<IOException>(() => File.WriteAllBytes(result, [9]));
                UsbResultRetirement.MarkForDeletion(file.SafeFileHandle);
            }

            Assert.Null(UsbResultRetirement.OpenVerifiedPath(exactPath));
            Assert.True(File.Exists(neighbor));
        }
        finally
        {
            File.Delete(result);
            File.Delete(neighbor);
            Directory.Delete(directory);
        }
    }
}
