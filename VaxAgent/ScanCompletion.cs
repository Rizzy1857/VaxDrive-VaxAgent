using System.Runtime.InteropServices;
using VaxDrive.Models;
using VaxDrive.Shared.Usb;

namespace VaxDrive.VaxAgent;

internal enum ScanStage { Visit, Screening, Definitions, Collection, Publication }

internal sealed record ScanCompletion(string Title, string Details, bool CanRetry, bool Warning, bool Failed = false)
{
    internal const string MediaRequired = "Connect exactly one checked-out VAXDRIVE USB and launch Start Scan again.";
    internal const int RemovalPending = 3;

    internal static bool Interactive => OperatingSystem.IsWindows() && Environment.UserInteractive &&
        !Console.IsInputRedirected && !Console.IsOutputRedirected && !Console.IsErrorRedirected;

    internal static int Finish(ScanResult scan, Func<UsbRemovalResult> request, Func<ScanCompletion, bool>? show)
    {
        Console.WriteLine("[+] Encrypted scan and signed receipt saved and verified.");
        while (true)
        {
            Console.WriteLine("[*] Requesting safe removal. Keep the USB connected...");
            var result = request();
            var screen = Saved(scan, result);
            Console.WriteLine($"[{(result.Confirmed ? "+" : "!")}] {screen.Title}\n{screen.Details}");
            Console.WriteLine($"USB removal: {result.Diagnostic}");
            if (show?.Invoke(screen) != true || !result.CanRetry)
                return result.Confirmed ? 0 : RemovalPending;
        }
    }

    internal static ScanCompletion Saved(ScanResult scan, UsbRemovalResult removal)
    {
        int total = scan.ModuleOutcomes.Count;
        int passed = scan.ModuleOutcomes.Count(item => item.Status == "succeeded");
        bool complete = total > 0 && passed == total && scan.CheckErrors.Count == 0;
        string heading = !removal.Confirmed ? "Scan saved. Ejection unconfirmed" :
            complete ? "Scan complete" : "Scan saved with incomplete checks";
        string counts = total == 0 ? "Check results unavailable." : $"{passed} of {total} checks completed.";
        string evidence = $"{counts} The encrypted result and signed receipt were saved and verified.";
        string next = removal.Confirmed ? "Return the drive to VaxDock." : "Return the drive to VaxDock after safe removal.";
        if (!complete) next += " Report the incomplete checks.";
        string details = removal.Confirmed
            ? $"{evidence}\n\n{removal.Message}\n\n{next}"
            : $"{removal.Message}\n\n{evidence} Do not repeat the scan.\n\n{next}";
        return new(heading, details, removal.CanRetry, !complete || !removal.Confirmed);
    }

    internal static ScanCompletion Failure(Exception failure, ScanStage stage = ScanStage.Visit)
    {
        // Keep untrusted file names, certificate details and private access codes
        // out of the operator dialog. Technical failures remain on the console.
        if (failure.Message == MediaRequired)
            return new("Check the USB connection", MediaRequired, false, false, true);
        string reason = failure switch
        {
            OperationCanceledException when failure.Message == "Access code entry canceled." =>
                "Code entry was canceled. The scan did not start.",
            OperationCanceledException => "The scan was canceled or the visit expired.",
            InvalidDataException when failure.Message.StartsWith("Signed USB visit expired", StringComparison.Ordinal) =>
                "The visit or a required credential expired. Ask VaxDock for a new visit.",
            InvalidDataException when failure.Message.StartsWith("Visit access code locked", StringComparison.Ordinal) =>
                "The code is locked. Return to VaxDock for a new visit.",
            _ when stage == ScanStage.Screening =>
                "USB safety checks did not pass. Do not open files on the drive. Contact your site security team.",
            _ when stage == ScanStage.Publication =>
                "The result could not be saved and verified. Return the drive to VaxDock for review. Do not repeat the scan.",
            UnauthorizedAccessException => "Check your assigned Windows account and permissions.",
            _ when stage == ScanStage.Visit =>
                "The USB or its visit could not be verified. Ask VaxDock staff to check the drive and workstation assignment.",
            _ when stage == ScanStage.Definitions =>
                "The scan could not start. Ask VaxDock staff to check the definitions and workstation setup.",
            _ => "The workstation checks stopped. Ask VaxDock staff to review the visit before trying again."
        };
        return new("Scan stopped", reason + "\n\nNo automatic ejection was requested. Keep the USB connected. " +
            "Use Windows Safely Remove Hardware and wait for confirmation. Preserve any files for VaxDock.",
            false, false, true);
    }

    internal bool Show()
    {
        // A native Windows dialog survives until acknowledged, including when
        // the Start menu shortcut owns the console. The collector stays portable.
        const uint Retry = 0x10, Close = 0x20;
        const int IdRetry = 4;
        try
        {
            int hr = TaskDialog(IntPtr.Zero, IntPtr.Zero, "VaxDrive | Start Scan", Title, Details,
                CanRetry ? Retry | Close : Close, new IntPtr(Failed ? 0xfffe : Warning ? 0xffff : 0xfffd), out int button);
            if (hr >= 0) return CanRetry && button == IdRetry;
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException) { }

        // Older Windows images may lack the common-controls dialog.
        try
        {
            Console.WriteLine($"\n{Title}\n{Details}");
            Console.WriteLine(CanRetry ? "Press R to retry ejection or Enter to close." : "Press Enter to close.");
            while (true)
            {
                var key = Console.ReadKey(intercept: true).Key;
                if (key is ConsoleKey.Enter or ConsoleKey.Escape) return false;
                if (CanRetry && key == ConsoleKey.R) return true;
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException) { return false; }
    }

    [DllImport("comctl32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int TaskDialog(IntPtr owner, IntPtr instance, string caption, string instruction,
        string content, uint buttons, IntPtr icon, out int pressed);
}
