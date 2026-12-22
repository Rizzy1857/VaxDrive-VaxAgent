using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace VaxDrive.VaxDock.Services;

internal static class ClamIsolation
{
    internal const int MaxBytes = 16 * 1024 * 1024;
    private static readonly HashSet<string> ProtectedRoots = new(StringComparer.OrdinalIgnoreCase)
    {
        "identity", "definitions", "verification", "results", "System Volume Information",
        "$RECYCLE.BIN", ".Spotlight-V100", ".fseventsd"
    };

    internal static IEnumerable<string> Candidates(string report, string root)
    {
        foreach (string line in report.Split('\n', StringSplitOptions.TrimEntries))
        {
            int end = line.LastIndexOf(": ", StringComparison.Ordinal);
            if (!line.StartsWith(root, StringComparison.OrdinalIgnoreCase) || end <= root.Length ||
                !line.EndsWith(" FOUND", StringComparison.Ordinal) ||
                line.Contains("Heuristics.Limits.Exceeded", StringComparison.OrdinalIgnoreCase)) continue;
            string relative = line[root.Length..end];
            if (relative.Any(c => char.IsControl(c) || "/:*?\"<>|".Contains(c)) ||
                relative.Split('\\').Any(s => s.Length == 0 || s.EndsWith('.') || s.EndsWith(' '))) continue;
            string top = relative.Split('\\')[0];
            if (ProtectedRoots.Contains(top) || top.StartsWith(".vax-definitions-", StringComparison.OrdinalIgnoreCase))
                continue;
            yield return relative;
        }
    }

    internal static async Task<int> RunAsync(DockMedia media, string report,
        Func<byte[], CancellationToken, Task<bool>> confirm, Action<string, byte[]> archive,
        CancellationToken token)
    {
        int isolated = 0;
        foreach (string relative in Candidates(report, media.Root).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            token.ThrowIfCancellationRequested();
            if (!media.IsPresent()) throw new IOException("Media changed.");
            string path = media.VolumePath + relative;
            using (var file = UsbResultRetirement.OpenVerifiedPath(path))
            {
                if (file is null || file.Length is <= 0 or > MaxBytes) continue;
                if (!await IsolateFileAsync(file, confirm, data => archive(relative, data), () =>
                {
                    if (!media.IsPresent()) throw new IOException("USB changed before isolation.");
                    UsbResultRetirement.MarkForDeletion(file.SafeFileHandle);
                }, token).ConfigureAwait(false)) continue;
            }
            if (!media.IsPresent()) throw new IOException("USB changed during isolation.");
            using var remaining = UsbResultRetirement.OpenVerifiedPath(path, false);
            if (remaining is not null) throw new IOException("Isolation could not be confirmed.");
            isolated++;
        }
        return isolated;
    }

    internal static async Task<bool> IsolateFileAsync(Stream source, Func<byte[], CancellationToken, Task<bool>> confirm,
        Action<byte[]> archive, Action remove, CancellationToken token)
    {
        if (source.Length is <= 0 or > MaxBytes) return false;
        byte[] bytes = new byte[source.Length];
        try
        {
            await source.ReadExactlyAsync(bytes, token).ConfigureAwait(false);
            if (!await confirm(bytes, token).ConfigureAwait(false)) return false;
            token.ThrowIfCancellationRequested();
            archive(bytes);
            token.ThrowIfCancellationRequested();
            remove();
            return true;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static byte[] Protect(string relative, byte[] data)
    {
        byte[] context = Encoding.UTF8.GetBytes(relative);
        byte[] payload = ProtectedData.Protect(data, context, DataProtectionScope.CurrentUser);
        byte[] check = ProtectedData.Unprotect(payload, context, DataProtectionScope.CurrentUser);
        try
        {
            if (!data.AsSpan().SequenceEqual(check)) throw new CryptographicException("Vault verification failed.");
            return payload;
        }
        finally { CryptographicOperations.ZeroMemory(check); }
    }
}
