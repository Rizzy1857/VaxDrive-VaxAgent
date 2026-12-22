using System.IO;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class ClamIsolationTests
{
    [Fact]
    public void OnlyOrdinaryPathsOnTheSelectedDriveAreCandidates()
    {
        const string report = """
            D:\other: Sample FOUND
            E:\..\other: Sample FOUND
            E:\folder\file:stream: Sample FOUND
            E:\folder\file: Heuristics.Limits.Exceeded.MaxFileSize FOUND
            E:\folder\file: Sample FOUND
            E:\a\.\b: Sample FOUND
            E:\x/y: Sample FOUND
            E:\results\scan.vax: Sample FOUND
            E:\verification\manifest.json: Sample FOUND
            E:\identity\registration.cert: Sample FOUND
            E:\definitions\definitions.enc: Sample FOUND
            """;
        Assert.Equal([@"folder\file"], ClamIsolation.Candidates(report, @"E:\"));
        Assert.False(UsbMalwareGate.ConfirmedInput("stdin: Heuristics.Limits.Exceeded.MaxScanSize FOUND"));
        Assert.False(UsbMalwareGate.ConfirmedInput("E:\\x: Sample FOUND"));
    }

    [Fact]
    public async Task ChangedOrOversizedFileIsPreserved()
    {
        using var file = new MemoryStream([1, 2]);
        Assert.False(await ClamIsolation.IsolateFileAsync(file, (_, _) => Task.FromResult(false),
            _ => throw new InvalidOperationException(), () => throw new InvalidOperationException(), default));
        using var large = new MemoryStream(new byte[ClamIsolation.MaxBytes + 1]);
        Assert.False(await ClamIsolation.IsolateFileAsync(large, (_, _) => throw new InvalidOperationException(),
            _ => throw new InvalidOperationException(), () => throw new InvalidOperationException(), default));
    }

    [Fact]
    public async Task ArchiveFailureOrCancellationPreservesSource()
    {
        using var file = new MemoryStream([1, 2]);
        await Assert.ThrowsAsync<IOException>(() => ClamIsolation.IsolateFileAsync(file,
            (_, _) => Task.FromResult(true), _ => throw new IOException(), () => throw new InvalidOperationException(), default));
        file.Position = 0;
        using var cancel = new CancellationTokenSource();
        await Assert.ThrowsAsync<OperationCanceledException>(() => ClamIsolation.IsolateFileAsync(file,
            (_, _) => Task.FromResult(true), _ => cancel.Cancel(), () => throw new InvalidOperationException(), cancel.Token));
    }

    [Fact]
    public async Task ManagedClamRunsWithoutDefenderRemediationAndKeepsHold()
    {
        int scans = 0;
        bool held = false;
        string? outcome = null;
        var gate = new UsbMalwareGate([new("Managed ClamAV", (_, _) => Task.FromResult(scans++ == 0 ? 1 : 0))], _ => true)
        {
            RecordDetection = (_, _) => held = true,
            IsolateClam = (_, _, _) => { Assert.True(held); return Task.FromResult(1); }
        };
        var result = await gate.RunAsync(new("E:\\", "volume"), (_, _) => throw new InvalidOperationException(),
            default, recordIsolation: (_, _, value) => outcome = value);
        Assert.Contains("isolated 1", outcome);
        Assert.Contains("USB remains held", result);
        Assert.Equal(2, scans);
    }

    [Fact]
    public void ArchiveRequiresLatestHoldAndActiveRegistration()
    {
        var path = Path.GetTempFileName();
        try
        {
            var registry = new UsbRegistry(path, DockSession.Engineering);
            var media = new DockMedia("E:\\", "test");
            registry.Enroll(media.VolumePath, "fixture");
            void Save() => registry.ArchiveProtected(media, "report", "sample", "digest", [12, 34]);
            Assert.Throws<IOException>(Save);
            registry.Hold(media, "report");
            Save();
            registry.Hold(media, "later");
            Assert.Throws<IOException>(Save);
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT COUNT(*) FROM UsbIsolationVault WHERE ProtectedBytes=X'0C22'";
            Assert.Equal(1L, command.ExecuteScalar());
        }
        finally
        {
            SqliteConnection.ClearPool(new SqliteConnection(new SqliteConnectionStringBuilder
                { DataSource = path, ForeignKeys = true }.ToString()));
            File.Delete(path);
        }
    }

    private sealed class WindowsOnlyAttribute : FactAttribute
    {
        public WindowsOnlyAttribute()
        {
            if (!OperatingSystem.IsWindows()) Skip = "Requires Windows DPAPI and volume handles.";
        }
    }

    [WindowsOnly]
    public async Task WindowsRecoversArchivedBytesAfterVerifiedHandleRemoval()
    {
        var folder = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "VaxVault-" + Guid.NewGuid().ToString("N")));
        string sample = Path.Combine(folder.FullName, "sample.txt");
        string database = Path.Combine(folder.FullName, "vault.db");
        try
        {
            string root = Path.GetPathRoot(sample)!;
            var media = new DockMedia(root, DockMedia.GetVolumePath(root)!);
            string relative = Path.GetRelativePath(root, sample);
            byte[] contents = RandomNumberGenerator.GetBytes(64);
            File.WriteAllBytes(sample, contents);
            var registry = new UsbRegistry(database, DockSession.Engineering);
            registry.Enroll(media.VolumePath, "fixture");
            string report = sample + ": Fixture FOUND";
            registry.Hold(media, report);
            int count = await ClamIsolation.RunAsync(media, report,
                (bytes, _) => Task.FromResult(bytes.SequenceEqual(contents)),
                (path, bytes) => registry.ArchiveDetection(media, report, path, bytes), default);
            Assert.Equal(1, count);
            Assert.False(File.Exists(sample));
            Assert.Equal("Quarantined", registry.StatusFor(media.VolumePath));
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = database, Pooling = false }.ToString());
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT ProtectedBytes FROM UsbIsolationVault";
            var encrypted = Assert.IsType<byte[]>(command.ExecuteScalar());
            Assert.Equal(contents, ProtectedData.Unprotect(encrypted, System.Text.Encoding.UTF8.GetBytes(relative),
                DataProtectionScope.CurrentUser));
        }
        finally
        {
            SqliteConnection.ClearPool(new SqliteConnection(new SqliteConnectionStringBuilder
                { DataSource = database, ForeignKeys = true }.ToString()));
            folder.Delete(true);
        }
    }

    private sealed class LiveClamAttribute : FactAttribute
    {
        public LiveClamAttribute()
        {
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("VAX_TEST_USB_ROOT")))
                Skip = "Provide a disposable test root and ClamAV executable.";
        }
    }

    [LiveClam]
    public async Task RealClamFixtureWhenConfigured()
    {
        string? root = Environment.GetEnvironmentVariable("VAX_TEST_USB_ROOT");
        if (root is null) return;
        string clam = Environment.GetEnvironmentVariable("VAX_TEST_CLAMSCAN") ?? throw new InvalidOperationException();
        string folder = Path.Combine(root, "VaxFixture-" + Guid.NewGuid().ToString("N"));
        string sample = Path.Combine(folder, "fixture.txt");
        string control = Path.Combine(folder, "control.txt");
        var local = Directory.CreateTempSubdirectory("VaxIsolation");
        string db = Path.Combine(local.FullName, "test.hsb");
        byte[] data = RandomNumberGenerator.GetBytes(128);
        Directory.CreateDirectory(folder);
        try
        {
            File.WriteAllText(db, $"{Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant()}:{data.Length}:VaxSafeFixture\n");
            File.WriteAllBytes(sample, data);
            File.WriteAllText(control, "untouched");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            Task<int> Scan(string target, byte[]? input = null) => UsbMalwareGate.RunProcessAsync(clam,
                ["--infected", "--recursive", "-d", db, target], timeout.Token, input);
            var initial = await Assert.ThrowsAsync<UsbMalwareGate.UsbDetection>(() => Scan(folder));
            Assert.Contains("VaxSafeFixture", initial.Message);
            Assert.Equal("fixture.txt", Assert.Single(ClamIsolation.Candidates(initial.Message, folder + Path.DirectorySeparatorChar)));
            byte[]? archived = null;
            using (var file = new FileStream(sample, FileMode.Open, FileAccess.Read, FileShare.Delete))
            {
                Assert.True(await ClamIsolation.IsolateFileAsync(file, async (bytes, _) =>
                {
                    var hit = await Assert.ThrowsAsync<UsbMalwareGate.UsbDetection>(() => Scan("-", bytes));
                    return UsbMalwareGate.ConfirmedInput(hit.Message);
                }, bytes => archived = SHA256.HashData(bytes), () => File.Delete(sample), timeout.Token));
            }
            Assert.Equal(SHA256.HashData(data), archived);
            Assert.False(File.Exists(sample));
            Assert.Equal("untouched", File.ReadAllText(control));
            Assert.Equal(0, await Scan(folder));
        }
        finally
        {
            File.Delete(sample);
            File.Delete(control);
            Directory.Delete(folder);
            local.Delete(true);
        }
    }
}
