using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace VaxDrive.Shared.Usb;

internal static class UsbEjection
{
    internal const string Fallback = "Ejection unconfirmed. Keep the USB connected. Close open files and use Windows Safely Remove Hardware. Wait for Windows confirmation.";
    internal const string Success = "Windows ejected the USB media. You can remove it.";

    internal static string? Capture(string root)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            if (root.Length != 3 || !Path.IsPathFullyQualified(root) ||
                new DriveInfo(root).DriveType != DriveType.Removable) return null;
            var name = new StringBuilder(64);
            return GetVolumeNameForVolumeMountPoint(root, name, name.Capacity) ? name.ToString() : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    internal static string Request(string root, string? volume) =>
        TryRequest(volume, () => Capture(root), Eject, () => Thread.Sleep(350)) ? Success : Fallback;

    internal static bool TryRequest(string? volume, Func<string?> current, Func<string, bool> eject, Action wait)
    {
        if (volume is null) return false;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (!volume.Equals(current(), StringComparison.OrdinalIgnoreCase)) return false;
            if (eject(volume))
            {
                // An inaccessible drive alone is never proof of a successful eject.
                for (int i = 0; i < 6; i++)
                {
                    wait();
                    if (current() is null && !Directory.Exists(volume)) return true;
                }
                return false;
            }
            if (attempt < 2) wait();
        }
        return false;
    }

    private static bool Eject(string volume)
    {
        // Address the captured volume directly. Never force a dismount on a busy device.
        using var handle = CreateFile(volume.TrimEnd('\\'), 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        return !handle.IsInvalid && SinglePartition(handle) && Control(handle, 0x00090018) // FSCTL_LOCK_VOLUME
            && FlushFileBuffers(handle) && Control(handle, 0x002D4808); // IOCTL_STORAGE_EJECT_MEDIA
    }

    private static bool SinglePartition(SafeFileHandle volume)
    {
        // IOCTL_STORAGE_GET_DEVICE_NUMBER returns device type, disk number and partition.
        byte[] device = new byte[12];
        if (!Query(volume, 0x002D1080, IntPtr.Zero, 0, device, device.Length, out int size, IntPtr.Zero)
            || size != device.Length || BitConverter.ToUInt32(device) != 7) return false;
        using var disk = CreateFile($@"\\.\PhysicalDrive{BitConverter.ToUInt32(device, 4)}",
            0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        byte[] layout = new byte[65536];
        return !disk.IsInvalid &&
            Query(disk, 0x00070050, IntPtr.Zero, 0, layout, layout.Length, out size, IntPtr.Zero) &&
            IsSinglePartition(layout.AsSpan(0, size), BitConverter.ToUInt32(device, 8));
    }

    // IOCTL_DISK_GET_DRIVE_LAYOUT_EX, Windows x64 DRIVE_LAYOUT_INFORMATION_EX
    // followed by PARTITION_INFORMATION_EX entries. MBR includes unused slots.
    internal static bool IsSinglePartition(ReadOnlySpan<byte> layout, uint expected)
    {
        const int header = 48, entry = 144;
        if (layout.Length < header || expected == 0 || BitConverter.ToUInt32(layout) > 1) return false;
        uint count = BitConverter.ToUInt32(layout[4..]);
        if (count > (layout.Length - header) / entry) return false;
        bool found = false;
        for (int i = 0; i < count; i++)
        {
            var partition = layout[(header + i * entry)..];
            long length = BitConverter.ToInt64(partition[16..]);
            if (length == 0) continue;
            if (length < 0 || found || BitConverter.ToUInt32(partition[24..]) != expected) return false;
            found = true;
        }
        return found;
    }

    [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl")]
    private static extern bool Query(SafeFileHandle handle, uint code, IntPtr input,
        uint inputSize, [Out] byte[] output, int outputSize, out int returned, IntPtr overlapped);

    private static bool Control(SafeFileHandle handle, uint code) =>
        DeviceIoControl(handle, code, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern bool GetVolumeNameForVolumeMountPoint(string root, StringBuilder name, int capacity);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll")]
    private static extern bool FlushFileBuffers(SafeFileHandle handle);
    [DllImport("kernel32.dll")]
    private static extern bool DeviceIoControl(SafeFileHandle handle, uint code, IntPtr input,
        uint inputSize, IntPtr output, uint outputSize, out uint returned, IntPtr overlapped);
}
