using System;
using System.IO;
using Xunit;
using VaxDrive.VaxAgent;

namespace VaxDrive.VaxAgent.Tests;

public class ProgramTests
{
    [Fact]
    public void GetDrivePath_ExistingExplicitRoot_ReturnsCanonicalPath()
    {
        string root = Path.Combine(Path.GetTempPath(), "vax-root-" + Guid.NewGuid());
        Directory.CreateDirectory(root);
        try
        {
            Assert.Equal(Path.GetFullPath(root), Program.GetDrivePath(new[] { root }));
        }
        finally
        {
            Directory.Delete(root);
        }
    }

    [Fact]
    public void GetDrivePath_MissingExplicitRoot_ThrowsDirectoryNotFoundException()
    {
        string root = Path.Combine(Path.GetTempPath(), "missing-vax-root-" + Guid.NewGuid());

        Assert.Throws<DirectoryNotFoundException>(() => Program.GetDrivePath(new[] { root }));
    }

    [Fact]
    public void GetDrivePath_MultipleRoots_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => Program.GetDrivePath(new[] { "one", "two" }));
    }

    [Fact]
    public void GetDrivePath_FileSystemRoot_PreservesRootSeparator()
    {
        string root = Path.GetPathRoot(Path.GetFullPath(Path.GetTempPath()))!;

        Assert.Equal(root, Program.GetDrivePath(new[] { root }));
    }
}
