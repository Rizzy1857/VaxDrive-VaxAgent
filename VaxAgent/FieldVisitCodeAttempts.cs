using System.IO;
using VaxDrive.Shared.Usb;

namespace VaxDrive.VaxAgent;

// The retry count is local to the operator profile. The signed commitment protects the
// high-entropy code independently of this counter; profile rollback can reset retries.
internal sealed class VisitCodeAttempts : IDisposable
{
    private readonly FileStream _file;
    private int _failures;

    internal VisitCodeAttempts(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        bool existing = true;
        try { _file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
        catch (FileNotFoundException)
        {
            existing = false;
            _file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        }

        try
        {
            if (!existing) Save(0);
            else if (_file.Length != 1 || (_failures = _file.ReadByte()) < 0 ||
                     _failures > 3)
                throw new InvalidDataException("Invalid visit access retry checkpoint. Return to Dock for reissue.");
        }
        catch { _file.Dispose(); throw; }
    }

    internal int Remaining => 3 - _failures;

    internal bool TryCode(UsbIssue issue, ReadOnlySpan<char> input, Action confirmActive)
    {
        confirmActive();
        if (Remaining == 0)
            throw new InvalidDataException("Visit access code locked after failed attempts. Return to Dock for reissue.");
        int previous = _failures;
        Save(previous + 1);
        if (!SignedUsbRecords.AcceptsCode(issue, input))
            return false;
        // A successful code check permits screening; the existing sequence reservation
        // is consumed immediately before inventory. Scanner failures can be retried.
        Save(previous);
        confirmActive();
        return true;
    }

    private void Save(int failures)
    {
        _file.Position = 0;
        _file.WriteByte((byte)failures);
        _file.Flush(flushToDisk: true);
        _failures = failures;
    }

    public void Dispose() => _file.Dispose();

    internal static void Prompt(UsbIssue issue, string checkpointDirectory, VisitExpiryMonitor expiry)
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
            throw new InvalidDataException("Start Scan requires an interactive console for private access code entry.");
        using var attempts = new VisitCodeAttempts(Path.Combine(checkpointDirectory, $"{issue.VisitId:N}.attempts"));
        Span<char> input = stackalloc char[SignedUsbRecords.MaximumCodeInputLength];
        try
        {
            while (attempts.Remaining > 0)
            {
                Console.Write($"Enter checkout access code ({attempts.Remaining} attempts remaining, Esc cancels): ");
                int length = 0;
                bool overflow = false;
                while (true)
                {
                    expiry.Token.ThrowIfCancellationRequested();
                    if (!Console.KeyAvailable)
                    {
                        Thread.Sleep(100);
                        continue;
                    }
                    var key = Console.ReadKey(intercept: true);
                    if (key.Key == ConsoleKey.Escape)
                        throw new OperationCanceledException("Access code entry canceled.");
                    if (key.Key == ConsoleKey.Enter)
                        break;
                    if (key.Key == ConsoleKey.Backspace)
                    {
                        if (length > 0) input[--length] = '\0';
                        continue;
                    }
                    if (key.KeyChar == '\0') continue;
                    if (length < input.Length) input[length++] = key.KeyChar;
                    else overflow = true;
                }
                Console.WriteLine();
                bool accepted = attempts.TryCode(issue, overflow ? ReadOnlySpan<char>.Empty : input[..length], expiry.ConfirmActive);
                input.Clear();
                if (accepted) return;
                Console.Error.WriteLine("[!] Incorrect checkout access code.");
            }
            throw new InvalidDataException("Visit access code locked after failed attempts. Return to Dock for reissue.");
        }
        finally { input.Clear(); }
    }
}
