using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using VaxDrive.VaxDock.Crypto;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Services;

public sealed class IngestSummary
{
    public int Detected { get; internal set; }
    public int Imported { get; internal set; }
    public int Rejected { get; internal set; }
    public bool Aborted { get; internal set; }
}

public sealed class IngestPipeline
{
    internal const int MaximumFileCount = 512;
    internal const int MaximumDirectoryEntries = 4_096;
    internal const int MaximumDirectoryDepth = 2;
    internal const int MaximumFileBytes = 8 * 1024 * 1024;
    internal static readonly TimeSpan MaximumImportDuration = TimeSpan.FromMinutes(2);

    private readonly ScanRepository _scanRepo;
    private readonly QuarantineService _quarantine;

    public IngestPipeline(ScanRepository scanRepo, QuarantineService quarantine)
    {
        _scanRepo = scanRepo;
        _quarantine = quarantine;
    }

    public async Task<IngestSummary> RunAsync(
        string drivePath,
        byte[] hmacKey,
        byte[] aesKey,
        CancellationToken cancellationToken = default)
    {
        var summary = new IngestSummary();
        string resultsPath = Path.Combine(drivePath, "results");
        if (!Directory.Exists(resultsPath)) return summary;

        var elapsed = Stopwatch.StartNew();

        try
        {
            foreach (string file in EnumerateResultFiles(resultsPath, cancellationToken))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (elapsed.Elapsed > MaximumImportDuration)
                {
                    throw new InvalidDataException("Import exceeded its total time budget.");
                }

                summary.Detected++;
                if (summary.Detected > MaximumFileCount)
                {
                    throw new InvalidDataException($"Import contains more than {MaximumFileCount} result files.");
                }

                try
                {
                    byte[]? jsonBytes = null;
                    try
                    {
                        byte[] fileBytes = await ReadBoundedFileAsync(file, cancellationToken).ConfigureAwait(false);
                        string sourceHash = Convert.ToHexString(SHA256.HashData(fileBytes)).ToLowerInvariant();

                        HmacVerifier.Verify(fileBytes, hmacKey);
                        jsonBytes = VaxDecryptor.Decrypt(fileBytes, aesKey);
                        ValidatedScan validated = ScanResultValidator.DeserializeAndValidate(jsonBytes, DateTimeOffset.UtcNow);

                        _scanRepo.Upsert(
                            validated.Result,
                            Encoding.UTF8.GetString(jsonBytes),
                            validated.SchemaVersion,
                            validated.EnvelopeTrust,
                            sourceHash,
                            Path.GetFileName(file));

                        summary.Imported++;
                    }
                    finally
                    {
                        if (jsonBytes != null) CryptographicOperations.ZeroMemory(jsonBytes);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is HmacVerificationException or CryptographicException or JsonException or InvalidDataException or IOException or UnauthorizedAccessException)
                {
                    summary.Rejected++;
                    _quarantine.Quarantine(Path.GetFileName(file), "Ingest rejected: " + ex.Message);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            summary.Aborted = true;
            _quarantine.Quarantine("<results>", "Import aborted: " + ex.Message);
        }

        return summary;
    }

    internal static async Task<byte[]> ReadBoundedFileAsync(string path, CancellationToken cancellationToken)
    {
        FileAttributes attributes = File.GetAttributes(path);
        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException("Result file is a reparse point.");
        }

        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        long length = stream.Length;
        if (length < 68 || length > MaximumFileBytes)
        {
            throw new InvalidDataException($"Result file size must be between 68 and {MaximumFileBytes} bytes.");
        }

        byte[] buffer = new byte[(int)length];
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException("Result file shrank during import.");
            offset += read;
        }

        byte[] growthProbe = new byte[1];
        if (await stream.ReadAsync(growthProbe.AsMemory(), cancellationToken).ConfigureAwait(false) != 0)
        {
            throw new InvalidDataException("Result file grew during import.");
        }

        return buffer;
    }

    internal static IEnumerable<string> EnumerateResultFiles(string resultsPath, CancellationToken cancellationToken)
    {
        string root = Path.GetFullPath(resultsPath)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string rootPrefix = root + Path.DirectorySeparatorChar;

        if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException("Results root cannot be a reparse point.");
        }

        var pending = new Queue<(string Path, int Depth)>();
        pending.Enqueue((root, 0));
        int entryCount = 0;

        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            (string directory, int depth) = pending.Dequeue();

            foreach (string entry in Directory.EnumerateFileSystemEntries(directory))
            {
                cancellationToken.ThrowIfCancellationRequested();
                entryCount++;
                if (entryCount > MaximumDirectoryEntries)
                {
                    throw new InvalidDataException($"Results tree contains more than {MaximumDirectoryEntries} entries.");
                }

                string fullPath = Path.GetFullPath(entry);
                if (!fullPath.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException("Results entry escapes the configured root.");
                }

                FileAttributes attributes = File.GetAttributes(fullPath);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidDataException("Results tree contains a reparse point.");
                }

                if ((attributes & FileAttributes.Directory) != 0)
                {
                    if (depth >= MaximumDirectoryDepth)
                    {
                        throw new InvalidDataException($"Results tree exceeds depth {MaximumDirectoryDepth}.");
                    }

                    pending.Enqueue((fullPath, depth + 1));
                }
                else if (Path.GetExtension(fullPath).Equals(".vax", StringComparison.OrdinalIgnoreCase))
                {
                    yield return fullPath;
                }
            }
        }
    }
}
