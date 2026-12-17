using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Services;

internal static class UsbResultRetirement
{
    internal static void Retire(UsbVisitStore store, DockMedia media, PendingUsbCleanup pending)
    {
        if (!media.IsPresent())
            throw new IOException("The enrolled USB is no longer present.");

        string path = Path.Combine(media.VolumePath, "results", $"{pending.ScanId:N}.vax");
        using (var file = OpenVerifiedPath(path))
        {
            if (file is null)
            {
                string digest = store.CleanupIntent(pending.VisitId, pending.Sequence, media.VolumePath)
                    ?? throw new IOException("The USB result is missing and has no recorded cleanup intent.");
                if (!media.IsPresent())
                    throw new IOException("The USB changed while checking cleanup.");
                store.RecordRetiredResult(pending.VisitId, pending.Sequence, media.VolumePath, digest, DateTimeOffset.UtcNow);
                return;
            }

            if (file.Length != pending.Length)
                throw new InvalidDataException("The USB result length has changed.");

            string observedDigest = Convert.ToHexString(SHA256.HashData(file));
            store.PrepareCleanup(pending.VisitId, pending.Sequence, media.VolumePath, observedDigest, DateTimeOffset.UtcNow);
            if (!media.IsPresent())
                throw new IOException("The USB changed before retirement.");

            MarkForDeletion(file.SafeFileHandle);
            file.Dispose();
            if (!media.IsPresent())
                throw new IOException("The USB changed before retirement could be confirmed.");

            using var remaining = OpenVerifiedPath(path);
            if (remaining is not null)
                throw new IOException("The USB result still exists after the retirement request.");

            store.RecordRetiredResult(pending.VisitId, pending.Sequence, media.VolumePath, observedDigest, DateTimeOffset.UtcNow);
        }
    }

    internal static FileStream? OpenVerifiedPath(string expectedVolumePath, bool forDeletion = true)
    {
        const uint genericRead = 0x80000000;
        const uint delete = 0x00010000;
        const uint openExisting = 3;
        const uint openReparsePoint = 0x00200000;
        SafeFileHandle handle = CreateFile(expectedVolumePath, forDeletion ? genericRead | delete : genericRead, 0, IntPtr.Zero, openExisting, openReparsePoint, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == 2) // ERROR_FILE_NOT_FOUND. A missing parent or device is a failure.
                    return null;

                throw new IOException("Could not open the USB result for exclusive retirement.", new Win32Exception(error));
            }

            if (!TryReadAttributes(handle, out var attributes))
                throw new IOException("Could not inspect the opened result.", new Win32Exception(Marshal.GetLastWin32Error()));

            if ((attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                throw new IOException("The USB result must be a regular file.");

            var finalName = new StringBuilder(1024);
            uint size = GetFinalPathNameByHandle(handle, finalName, (uint)finalName.Capacity, 1); // VOLUME_NAME_GUID
            if (size == 0 || size >= finalName.Capacity ||
                !string.Equals(expectedVolumePath, finalName.ToString(), StringComparison.OrdinalIgnoreCase))
                throw new IOException("The result resolved outside its expected USB path.");

            var stream = new FileStream(handle, FileAccess.Read);
            return stream;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
        finally
        {
            if (handle.IsInvalid)
                handle.Dispose();
        }
    }

    internal static SafeFileHandle LockVerificationDirectory(string directory)
    {
        const uint readAttributes = 0x80;
        const uint shareReadWrite = 3;
        const uint openExisting = 3;
        const uint directoryWithoutFollowingLinks = 0x02200000;
        var handle = CreateFile(directory, readAttributes, shareReadWrite, IntPtr.Zero,
            openExisting, directoryWithoutFollowingLinks, IntPtr.Zero);
        var path = new StringBuilder(1024);
        if (handle.IsInvalid ||
            !TryReadAttributes(handle, out var attributes) ||
            (attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory ||
            GetFinalPathNameByHandle(handle, path, (uint)path.Capacity, 1) != directory.Length ||
            !string.Equals(path.ToString(), directory, StringComparison.OrdinalIgnoreCase))
        {
            handle.Dispose();
            throw new IOException("Cannot lock the expected USB verification directory.");
        }
        return handle;
    }

    internal static void MarkForDeletion(SafeFileHandle handle)
    {
        byte deleteFile = 1;
        if (!SetFileInformationByHandle(handle, 4, ref deleteFile, 1)) // FileDispositionInfo
            throw new IOException("Windows refused to retire the opened result.", new Win32Exception(Marshal.GetLastWin32Error()));
    }

    private static bool TryReadAttributes(SafeFileHandle handle, out FileAttributes attributes)
    {
        if (GetFileInformationByHandleEx(handle, 9, out var tagged, (uint)Marshal.SizeOf<AttributeTagInfo>()))
        {
            attributes = tagged.Attributes;
            return true;
        }

        // Some filesystems, including exFAT, reject FileAttributeTagInfo.
        if (Marshal.GetLastWin32Error() is (1 or 50 or 87) && GetFileInformationByHandle(handle, out var basic))
        {
            attributes = basic.Attributes;
            return true;
        }

        attributes = default;
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicFileInformation
    {
        public FileAttributes Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out BasicFileInformation info);

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTagInfo
    {
        public FileAttributes Attributes;
        public uint ReparseTag;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint sharing, IntPtr security,
        uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass,
        out AttributeTagInfo info, uint size);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint length, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int informationClass,
        ref byte info, uint size);
}
