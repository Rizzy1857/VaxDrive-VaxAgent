using System.IO;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Services;

internal static class UsbClosedVisitRetirement
{
    internal static void Retire(DockMedia media, Guid confirmedVisit, UsbVisitStore store,
        UsbRegistry registry, DockSession session, CancellationToken token)
    {
        void Confirm()
        {
            token.ThrowIfCancellationRequested();
            session.ConfirmMediaAccess();
            if (!DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()) || !media.IsPresent() ||
                registry.StatusFor(media.VolumePath) != "Active" || store.FindReturnVisit(media.VolumePath) is not null)
                throw new IOException("USB selection or authorization changed.");
        }

        Confirm();
        var closed = store.ReadClosedMetadata(media.VolumePath)
            ?? throw new InvalidDataException("No reconciled closed visit exists for this USB.");
        if (closed.VisitId != confirmedVisit)
            throw new InvalidDataException("The closed visit changed.");
        using var verificationLock = UsbResultRetirement.LockVerificationDirectory(Path.Combine(media.VolumePath, "verification"));
        using var resultsLock = UsbResultRetirement.LockVerificationDirectory(Path.Combine(media.VolumePath, "results"));

        void CheckDirectory(string folder)
        {
            foreach (var entry in new DirectoryInfo(Path.Combine(media.VolumePath, folder)).EnumerateFileSystemInfos())
            {
                string relative = Path.Combine(folder, entry.Name);
                if ((entry.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 ||
                    !closed.Files.ContainsKey(relative))
                    throw new InvalidDataException("Unexpected file in closed visit folders. Preserve it for reconciliation.");
            }
        }

        void CheckBytes(FileStream file, byte[] expected)
        {
            if (file.Length != expected.Length) throw new InvalidDataException("Closed visit metadata length changed.");
            byte[] observed = new byte[expected.Length];
            file.ReadExactly(observed);
            if (!observed.AsSpan().SequenceEqual(expected))
                throw new InvalidDataException("Closed visit metadata differs from the archived record.");
        }

        CheckDirectory("verification");
        CheckDirectory("results");
        foreach (var entry in closed.Files)
        {
            Confirm();
            using var file = UsbResultRetirement.OpenVerifiedPath(Path.Combine(media.VolumePath, entry.Key), false);
            if (file is null)
            {
                if (!closed.CleanupStarted)
                    throw new InvalidDataException("Closed visit metadata is missing without a cleanup record.");
            }
            else
            {
                if (closed.CleanupCompleted)
                    throw new InvalidDataException("Closed visit metadata reappeared after cleanup. Reconcile the drive.");
                CheckBytes(file, entry.Value);
            }
        }

        if (closed.CleanupCompleted) return;
        if (!closed.CleanupStarted)
            store.RecordClosedMetadataCleanup(media.VolumePath, closed.VisitId, completed: false);
        foreach (var entry in closed.Files)
        {
            Confirm();
            using var file = UsbResultRetirement.OpenVerifiedPath(Path.Combine(media.VolumePath, entry.Key));
            if (file is null) continue;
            CheckBytes(file, entry.Value);
            Confirm();
            UsbResultRetirement.MarkForDeletion(file.SafeFileHandle);
        }

        Confirm();
        if (Directory.EnumerateFileSystemEntries(Path.Combine(media.VolumePath, "verification")).Any() ||
            Directory.EnumerateFileSystemEntries(Path.Combine(media.VolumePath, "results")).Any())
            throw new IOException("Closed visit metadata retirement did not finish. Retry after reconciliation.");
        store.RecordClosedMetadataCleanup(media.VolumePath, closed.VisitId, completed: true);
    }
}
