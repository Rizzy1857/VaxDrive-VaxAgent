using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VaxDrive.Shared.Usb;
using VaxDrive.Shared.Evidence;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Services;

internal static class UsbReturnImport
{
    private const int MaximumReceiptBytes = 16 * 1024;

    internal static int Import(UsbVisitStore store, DockMedia media, Guid? confirmedVisit, CancellationToken token,
        UsbClosureCheckpoint? closure = null)
    {
        token.ThrowIfCancellationRequested();
        var visit = store.FindReturnVisit(media.VolumePath);
        if (visit?.Id != confirmedVisit || (closure is not null && closure.VisitId != confirmedVisit))
            throw new InvalidDataException("The open visit changed during screening. Review the USB again.");
        if (visit is null)
            return 0;

        byte[]? Read(string relativePath, int maximumBytes)
        {
            token.ThrowIfCancellationRequested();
            if (!media.IsPresent())
                throw new IOException("The enrolled volume changed during return import.");

            using var stream = UsbResultRetirement.OpenVerifiedPath(Path.Combine(media.VolumePath, relativePath), forDeletion: false);
            if (stream is null)
                return null;

            long length = stream.Length;
            if (length <= 0 || length > maximumBytes)
                throw new InvalidDataException("A USB return file exceeds its permitted size.");

            byte[] data = new byte[(int)length];
            stream.ReadExactly(data);
            if (!media.IsPresent())
                throw new IOException("The enrolled volume changed while reading a return file.");
            return data;
        }

        VerifyIssueCopies(visit, Read);
        string results = Path.Combine(media.VolumePath, "results");
        if ((File.GetAttributes(results) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new IOException("The USB results folder must be a regular directory.");

        var names = Directory.EnumerateFileSystemEntries(results)
            .Take(IngestPipeline.MaximumDirectoryEntries + 1).Select(Path.GetFileName).ToArray();
        if (names.Length > IngestPipeline.MaximumDirectoryEntries)
            throw new InvalidDataException("The USB return folder contains too many entries.");

        int imported = ImportReceipts(store, visit, media.VolumePath, names, Read,
            WindowsVax2Recipients.OpenDecryptionKey, closure, token);
        if (closure is not null)
        {
            token.ThrowIfCancellationRequested();
            if (!media.IsPresent())
                throw new IOException("The enrolled volume changed before visit closure.");

            store.CloseReturnedVisit(closure.VisitId, closure.Sequence, closure.ReceiptDigest, DateTimeOffset.UtcNow);
        }

        return imported;
    }

    internal static void CloseExpiredEmptyVisit(UsbVisitStore store, DockMedia media, Guid expectedVisit,
        string reason, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var visit = store.FindReturnVisit(media.VolumePath);
        if (visit?.Id != expectedVisit)
            throw new InvalidDataException("The open visit changed.");
        string verification = Path.Combine(media.VolumePath, "verification");
        string results = Path.Combine(media.VolumePath, "results");
        using var verificationLock = UsbResultRetirement.LockVerificationDirectory(verification);
        using var resultsLock = UsbResultRetirement.LockVerificationDirectory(results);
        byte[]? Read(string relative, int limit)
        {
            using var file = UsbResultRetirement.OpenVerifiedPath(Path.Combine(media.VolumePath, relative), false);
            if (file is null || file.Length <= 0 || file.Length > limit)
                return null;
            byte[] bytes = new byte[(int)file.Length];
            file.ReadExactly(bytes);
            return bytes;
        }

        VerifyIssueCopies(visit, Read);
        var names = Directory.EnumerateFileSystemEntries(verification).Take(3).Select(Path.GetFileName).ToHashSet(StringComparer.Ordinal);
        if (!names.SetEquals(["manifest.json", "manifest.sig"]) || Directory.EnumerateFileSystemEntries(results).Any())
            throw new InvalidDataException("Unexpected files or evidence exist. Use the normal return workflow and preserve all files.");
        token.ThrowIfCancellationRequested();
        if (!media.IsPresent() || !DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()))
            throw new IOException("USB selection changed before closure.");
        store.CloseExpiredEmptyVisit(media.VolumePath, visit, reason, DateTimeOffset.UtcNow);
    }

    internal static void VerifyIssueCopies(UsbReturnVisit visit, Func<string, int, byte[]?> read)
    {
        if (read(Path.Combine("verification", "manifest.json"), MaximumReceiptBytes) is not { } issue ||
            read(Path.Combine("verification", "manifest.sig"), 64) is not { } signature ||
            !issue.AsSpan().SequenceEqual(visit.Issue) || !signature.AsSpan().SequenceEqual(visit.Signature))
            throw new InvalidDataException("The returned issue does not match Dock's reserved visit.");
    }

    internal static int ImportReceipts(UsbVisitStore store, UsbReturnVisit visit, string volumePath,
        IEnumerable<string?> names, Func<string, int, byte[]?> read, Func<Guid, Vax2RecipientKey> resolveRecipient,
        UsbClosureCheckpoint? closure = null, CancellationToken token = default)
    {
        var receipts = new List<(long Sequence, Guid ScanId, byte[] Payload, byte[] Signature)>();
        var resultNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var signatureNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string? name in names)
        {
            token.ThrowIfCancellationRequested();
            if (name is not null && name.EndsWith(".vax", StringComparison.Ordinal))
            {
                if (!Guid.TryParseExact(name[..^4], "N", out _) || !resultNames.Add(name))
                    throw new InvalidDataException("Unexpected result name in the USB return.");
                continue;
            }

            if (name is not null && name.EndsWith(".receipt.sig", StringComparison.Ordinal))
            {
                if (!Guid.TryParseExact(name[..^12], "N", out _) || !signatureNames.Add(name))
                    throw new InvalidDataException("Unexpected signature name in the USB return.");
                continue;
            }

            if (name is null || !name.EndsWith(".receipt.json", StringComparison.Ordinal) ||
                !Guid.TryParseExact(name[..^13], "N", out Guid scanId) || receipts.Count >= IngestPipeline.MaximumFileCount)
                throw new InvalidDataException("Unexpected file or receipt count in the USB return.");

            byte[] payload = read(Path.Combine("results", name), MaximumReceiptBytes)
                ?? throw new InvalidDataException("A listed receipt disappeared during return import.");
            byte[] signature = read(Path.Combine("results", $"{scanId:N}.receipt.sig"), 64)
                ?? throw new InvalidDataException("A USB return receipt has no signature.");
            // This parse provides a processing order only. The store verifies every new receipt.
            var index = JsonSerializer.Deserialize<UsbReceipt>(payload);
            if (index is null || index.ScanId != scanId || index.Sequence <= 0)
                throw new InvalidDataException("A receipt does not match its result filename.");

            receipts.Add((index.Sequence, scanId, payload, signature));
        }

        var receiptIds = receipts.Select(r => r.ScanId).ToHashSet();
        if (receiptIds.Count != receipts.Count || receipts.Select(r => r.Sequence).Distinct().Count() != receipts.Count ||
            signatureNames.Count != receipts.Count ||
            receipts.Any(r => !signatureNames.Contains($"{r.ScanId:N}.receipt.sig")) ||
            resultNames.Any(name => !receiptIds.Contains(Guid.ParseExact(name[..^4], "N"))))
            throw new InvalidDataException("The USB return contains duplicate or unmatched receipt files.");

        if (closure is not null &&
            (closure.VisitId != visit.Id || receipts.Count != closure.Sequence || resultNames.Count != 0))
            throw new InvalidDataException("Visit closure requires every recorded receipt and no remaining result files.");

        using ECDsa signer = ECDsa.Create();
        signer.ImportSubjectPublicKeyInfo(visit.WorkstationKey, out int consumed);
        if (consumed != visit.WorkstationKey.Length)
            throw new CryptographicException("The stored workstation public key contains trailing data.");

        int archived = 0;
        foreach (var receipt in receipts.OrderBy(entry => entry.Sequence))
        {
            token.ThrowIfCancellationRequested();
            var recorded = store.FindRecordedReceipt(visit.Id, receipt.Sequence);
            if (recorded is not null &&
                (!receipt.Payload.AsSpan().SequenceEqual(recorded.Payload) ||
                 !receipt.Signature.AsSpan().SequenceEqual(recorded.Signature)))
                throw new InvalidDataException("A previously archived receipt has changed.");

            string resultName = $"{receipt.ScanId:N}.vax";
            byte[]? result = resultNames.Contains(resultName)
                ? read(Path.Combine("results", resultName), IngestPipeline.MaximumFileBytes)
                    ?? throw new InvalidDataException("A listed result disappeared during return import.")
                : null;

            if (closure is not null && (recorded is null || !recorded.Retired))
                throw new InvalidDataException("A receipt is missing a completed retirement record.");

            if (recorded is not null)
            {
                bool consistent = result is null
                    ? recorded.Retired || store.CleanupIntent(visit.Id, receipt.Sequence, volumePath) is not null
                    : !recorded.Retired && result.AsSpan().SequenceEqual(store.ReadArchive(visit.Id, receipt.Sequence));
                if (!consistent)
                    throw new InvalidDataException("A previously archived result disagrees with the return state.");
                continue;
            }

            if (result is null)
                throw new InvalidDataException("A new receipt has no matching encrypted result.");

            store.RecordVerifiedReceipt(visit.Id, receipt.Payload, receipt.Signature, result, signer, (verified, connection, transaction) =>
            {
                token.ThrowIfCancellationRequested();
                using var recipient = resolveRecipient(Vax2Envelope.ReadRecipientId(result));
                Vax2Evidence evidence = Vax2Envelope.Decrypt(result, recipient.RecipientId, recipient.Key);
                try
                {
                    ValidatedScan validated = ScanResultValidator.DeserializeAndValidate(evidence.Plaintext, DateTimeOffset.UtcNow);
                    if (validated.SchemaVersion != evidence.SchemaVersion ||
                        !Guid.TryParse(validated.Result.ScanId, out Guid evidenceId) || evidenceId != verified.ScanId)
                        throw new InvalidDataException("The returned evidence does not match its receipt and envelope metadata.");

                    ScanRepository.UpsertWithinTransaction(connection, transaction, validated.Result, string.Empty,
                        validated.SchemaVersion, ScanRepository.ReceiptVerifiedTrust, verified.Result.Sha256, verified.Result.Name);
                    token.ThrowIfCancellationRequested();
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(evidence.Plaintext);
                }
            });
            archived++;
        }

        return archived;
    }
}
