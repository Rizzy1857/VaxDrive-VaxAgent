using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace VaxDrive.VaxAgent.Checks;

internal static class TrustedSystemProcess
{
    internal const int MaximumOutputCharacters = 4 * 1024 * 1024;

    internal static string Run(string executableName, string arguments, CancellationToken cancellationToken)
    {
        string systemDirectory = Environment.SystemDirectory;
        if (string.IsNullOrWhiteSpace(systemDirectory))
            throw new InvalidOperationException("Windows system directory is unavailable.");

        string executablePath = Path.Combine(systemDirectory, executableName);
        string expectedPath = Path.GetFullPath(executablePath);
        string expectedPrefix = Path.GetFullPath(systemDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!expectedPath.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase) || !File.Exists(expectedPath))
            throw new FileNotFoundException($"Trusted system executable was not found: {executableName}");

        var startInfo = new ProcessStartInfo
        {
            FileName = expectedPath,
            Arguments = arguments,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = systemDirectory
        };

        using Process process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"{executableName} failed to start.");
        using CancellationTokenRegistration registration = cancellationToken.Register(() =>
        {
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
        });

        using var linkedCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<string> stdout = ReadBoundedAsync(process.StandardOutput, linkedCancellation.Token);
        Task<string> stderr = ReadBoundedAsync(process.StandardError, linkedCancellation.Token);
        Task exit = process.WaitForExitAsync(linkedCancellation.Token);
        try
        {
            Task.WhenAll(new Task[] { stdout, stderr, exit }).GetAwaiter().GetResult();
        }
        catch
        {
            linkedCancellation.Cancel();
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
            throw;
        }

        string output = stdout.Result;
        string error = stderr.Result;
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"{executableName} exited with code {process.ExitCode}: {Bound(error, 512)}");
        return output;
    }

    private static string Bound(string value, int limit) =>
        value.Length <= limit ? value : value.Substring(0, limit);

    private static async Task<string> ReadBoundedAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        var output = new StringBuilder();
        char[] buffer = new char[8 * 1024];
        while (true)
        {
            int read = await reader.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (read == 0) return output.ToString();
            if (output.Length + read > MaximumOutputCharacters)
                throw new InvalidDataException("System process output exceeded the supported limit.");
            output.Append(buffer, 0, read);
        }
    }
}
