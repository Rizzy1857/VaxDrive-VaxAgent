using System;
using System.IO;
using System.Threading;

namespace VaxDrive.Shared.Usb;

internal enum UsbRemovalStatus { Confirmed, Busy, Denied, Unsupported, Changed, Unconfirmed, Failed }

internal sealed record UsbRemovalResult(UsbRemovalStatus Status, string Stage, int Code = 0, int Veto = 0)
{
    internal bool Confirmed => Status == UsbRemovalStatus.Confirmed;
    internal bool CanRetry => Status == UsbRemovalStatus.Busy;
    internal int Attempts { get; init; } = 1;
    internal string Diagnostic => $"{Status} ({Stage}, code {Code}, veto {Veto})" +
        (Attempts > 1 ? $" after {Attempts} attempts" : "");

    internal string Message => Status switch
    {
        UsbRemovalStatus.Confirmed => "Windows confirmed ejection. You can safely remove the USB.",
        UsbRemovalStatus.Changed => "The selected USB is missing or changed. No safe removal was confirmed. Check the connected devices before continuing.",
        _ => Reason + " Keep the USB connected. " +
            (CanRetry ? "Close open files and retry ejection, or use " : "Use ") +
            "Windows Safely Remove Hardware and wait for confirmation."
    };

    private string Reason => Status switch
    {
        UsbRemovalStatus.Busy => "Windows could not release the USB. It may still be in use.",
        UsbRemovalStatus.Denied => "Windows denied automatic removal.",
        UsbRemovalStatus.Unsupported => "VaxDrive could not verify a single removable USB disk.",
        _ => "Windows did not confirm ejection."
    };
}

// Preserve both identities across automatic retries and explicit operator retries.
// A drive letter, label or disk number alone can be reused by a replacement device.
internal sealed record UsbRemovalTarget(uint Disk, uint Partition, string DiskId, string UsbId, uint UsbNode);

internal enum UsbRemovalObservation { Pending, Removed, Changed }

internal interface IUsbRemovalPlatform
{
    UsbRemovalTarget Resolve();
    void Request(UsbRemovalTarget target);
    UsbRemovalObservation Observe(UsbRemovalTarget target);
}

internal sealed class UsbRemovalException(UsbRemovalResult result) : IOException(result.Diagnostic)
{
    internal UsbRemovalResult Result => result;
}

internal sealed class UsbEjection(IUsbRemovalPlatform platform, Action<int> wait)
{
    internal UsbEjection(string root, string volume)
        : this(new WindowsUsbRemoval(root, volume), Thread.Sleep) { }

    private UsbRemovalTarget? _original;
    private UsbRemovalResult? _terminal;

    internal UsbRemovalResult Request()
    {
        if (_terminal is not null) return _terminal;
        for (int attempt = 1; ; attempt++)
        {
            var result = TryRemove() with { Attempts = attempt };
            // An accepted request must never be repeated, even if its
            // confirmation is delayed. Windows may be stopping the device.
            if (!result.CanRetry) return _terminal = result;
            if (attempt == 3) return result;

            // Temporary handles can outlive publication by more than 500 ms.
            // Re-resolve the same device after each one- or two-second pause.
            wait(attempt * 1000);
        }
    }

    private UsbRemovalResult TryRemove()
    {
        bool accepted = false;
        try
        {
            var current = platform.Resolve();
            _original ??= current;
            if (current != _original)
                return new(UsbRemovalStatus.Changed, "device identity");

            platform.Request(current);
            accepted = true;
            for (int i = 0; i < 16; i++)
            {
                if (i != 0) wait(250);
                switch (platform.Observe(current))
                {
                    case UsbRemovalObservation.Removed:
                        return new(UsbRemovalStatus.Confirmed, "Windows safe removal");
                    case UsbRemovalObservation.Changed:
                        return new(UsbRemovalStatus.Changed, "removal confirmation");
                }
            }
            return new(UsbRemovalStatus.Unconfirmed, "removal confirmation");
        }
        catch (UsbRemovalException ex)
        {
            return accepted ? ex.Result with { Status = UsbRemovalStatus.Unconfirmed } : ex.Result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException or NotSupportedException or
            DllNotFoundException or EntryPointNotFoundException)
        {
            return accepted
                ? new(UsbRemovalStatus.Unconfirmed, "removal confirmation", ex.HResult)
                : new(UsbRemovalStatus.Failed, "Windows removal", ex.HResult);
        }
    }
}
