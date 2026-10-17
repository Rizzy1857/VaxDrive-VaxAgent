using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Tests.Services;

public sealed class IngestPipelineBoundsTests
{
    [Fact]
    public async Task ReadBoundedFileAsync_OversizedFile_IsRejectedBeforeAllocation()
    {
        string path = Path.GetTempFileName();
        try
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                stream.SetLength(IngestPipeline.MaximumFileBytes + 1L);
            }

            await Assert.ThrowsAsync<InvalidDataException>(() =>
                IngestPipeline.ReadBoundedFileAsync(path, CancellationToken.None));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void EnumerateResultFiles_ReturnsOnlyVaxFilesWithinDepthLimit()
    {
        string root = Path.Combine(Path.GetTempPath(), "vax-ingest-" + Guid.NewGuid());
        string dated = Path.Combine(root, "2026-09-29");
        Directory.CreateDirectory(dated);
        File.WriteAllBytes(Path.Combine(dated, "scan.vax"), new byte[68]);
        File.WriteAllText(Path.Combine(dated, "ignore.txt"), "ignore");

        try
        {
            string[] files = IngestPipeline.EnumerateResultFiles(root, CancellationToken.None).ToArray();

            Assert.Single(files);
            Assert.True(files[0].EndsWith("scan.vax", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void EnumerateResultFiles_ExcessiveDepth_IsRejected()
    {
        string root = Path.Combine(Path.GetTempPath(), "vax-ingest-depth-" + Guid.NewGuid());
        Directory.CreateDirectory(Path.Combine(root, "one", "two", "three"));

        try
        {
            Assert.Throws<InvalidDataException>(() =>
                IngestPipeline.EnumerateResultFiles(root, CancellationToken.None).ToArray());
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}
