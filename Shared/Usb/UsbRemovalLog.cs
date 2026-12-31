using System;
using System.IO;

namespace VaxDrive.Shared.Usb;

internal enum UsbOperation { Checkout, Scan, Closure }

internal static class UsbRemovalLog
{
    // Per-user troubleshooting only, separate from evidence and the audit outbox.
    // Do not store a device ID, file/veto name, account, visit or access code.
    internal static UsbRemovalResult Record(UsbOperation operation, UsbRemovalResult result)
    {
        try
        {
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (Path.IsPathFullyQualified(local) && new DriveInfo(local).DriveType == DriveType.Fixed)
                Append(Path.Combine(local, "VaxDrive"), operation, result);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or NotSupportedException or ArgumentException)
        {
            // A failed log write must not change the Windows removal result.
            System.Diagnostics.Trace.TraceWarning("USB diagnostic log unavailable ({0}).", ex.HResult);
        }
        return result;
    }

    internal static void Append(string folder, UsbOperation operation, UsbRemovalResult result)
    {
        var dir = Directory.CreateDirectory(folder);
        if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) return;
        string file = Path.Combine(folder, "usb-removal.log");
        if (File.Exists(file) && (File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) return;
        using var stream = new FileStream(file, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
        if (stream.Length >= 256 * 1024) stream.SetLength(0);
        stream.Seek(0, SeekOrigin.End);
        using var writer = new StreamWriter(stream);
        writer.WriteLine($"{DateTimeOffset.UtcNow:O} {operation} {result.Diagnostic}");
    }
}
