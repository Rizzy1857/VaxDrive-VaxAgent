using System.Buffers.Binary;
using System.IO;

namespace VaxDrive.VaxAgent;

// This checkpoint detects rollback on the current operator profile. It is not a trusted
// hardware clock or protection against deliberate deletion/restoration of the profile.
internal sealed class VisitClock : IDisposable
{
    private static readonly TimeSpan RollbackTolerance = TimeSpan.FromSeconds(2);
    private readonly TimeProvider _time;
    private readonly FileStream _checkpoint;
    private readonly object _sync = new();
    private DateTimeOffset _last;
    private long _timestamp;

    internal VisitClock(string path, TimeProvider time)
    {
        _time = time;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        bool existing = true;
        try { _checkpoint = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
        catch (FileNotFoundException)
        {
            existing = false;
            _checkpoint = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        }

        try
        {
            _timestamp = _time.GetTimestamp();
            _last = _time.GetUtcNow();
            if (existing)
            {
                if (_checkpoint.Length != sizeof(long))
                    throw new InvalidDataException("Invalid local visit clock checkpoint. Contact site IT.");
                Span<byte> bytes = stackalloc byte[sizeof(long)];
                _checkpoint.ReadExactly(bytes);
                long ticks = BinaryPrimitives.ReadInt64LittleEndian(bytes);
                if (ticks <= 0 || ticks > DateTimeOffset.MaxValue.UtcTicks)
                    throw new InvalidDataException("Invalid local visit clock checkpoint. Contact site IT.");
                _last = new DateTimeOffset(ticks, TimeSpan.Zero);
            }
            Observe();
        }
        catch { _checkpoint.Dispose(); throw; }
    }

    internal DateTimeOffset Observe()
    {
        lock (_sync)
        {
            long timestamp = _time.GetTimestamp();
            DateTimeOffset wall = _time.GetUtcNow();
            DateTimeOffset floor = _last + _time.GetElapsedTime(_timestamp, timestamp);
            if (floor - wall > RollbackTolerance)
                throw new InvalidDataException("Workstation clock moved backwards. Contact site IT before retrying.");

            _last = wall > floor ? wall : floor;
            _timestamp = timestamp;
            Span<byte> bytes = stackalloc byte[sizeof(long)];
            BinaryPrimitives.WriteInt64LittleEndian(bytes, _last.UtcTicks);
            _checkpoint.Position = 0;
            _checkpoint.Write(bytes);
            _checkpoint.Flush(flushToDisk: true);
            return _last;
        }
    }

    internal DateTimeOffset ConfirmActive(DateTimeOffset expiresAt)
    {
        DateTimeOffset now = Observe();
        if (now >= expiresAt)
            throw new InvalidDataException("Signed USB visit expired. Return the USB to Dock for reconciliation and reissue.");
        return now;
    }

    public void Dispose() => _checkpoint.Dispose();
}

internal sealed class VisitExpiryMonitor : IDisposable
{
    private readonly VisitClock _clock;
    private readonly DateTimeOffset _expiry;
    private readonly CancellationTokenSource _operation = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _monitor;
    private volatile Exception? _failure;

    internal VisitExpiryMonitor(VisitClock clock, DateTimeOffset expiry)
    {
        _clock = clock;
        _expiry = expiry;
        ShowRemaining(expiry, clock.ConfirmActive(expiry));
        _monitor = MonitorAsync();
    }

    internal CancellationToken Token => _operation.Token;

    internal void ConfirmActive()
    {
        if (_failure is { } failure)
            throw new InvalidDataException(failure.Message, failure);
        _clock.ConfirmActive(_expiry);
    }

    internal void BeginPublication()
    {
        _stop.Cancel();
        _monitor.GetAwaiter().GetResult();
        ConfirmActive();
    }

    internal static void ShowRemaining(DateTimeOffset expiry, DateTimeOffset now)
    {
        TimeSpan remaining = expiry - now;
        Console.WriteLine($"[*] Visit expires {expiry:u}. Remaining: {Math.Max(0, Math.Ceiling(remaining.TotalSeconds)):0} seconds.");
        if (remaining <= TimeSpan.FromMinutes(5))
            Console.WriteLine("[!] Visit expires within five minutes. Return to Dock for reissue when expired.");
    }

    private async Task MonitorAsync()
    {
        try
        {
            DateTimeOffset lastReport = _clock.ConfirmActive(_expiry);
            bool warned = _expiry - lastReport <= TimeSpan.FromMinutes(5);
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), _stop.Token).ConfigureAwait(false);
                DateTimeOffset now = _clock.ConfirmActive(_expiry);
                bool nearExpiry = _expiry - now <= TimeSpan.FromMinutes(5);
                if (now - lastReport >= TimeSpan.FromSeconds(30) || nearExpiry && !warned)
                {
                    ShowRemaining(_expiry, now);
                    lastReport = now;
                    warned = nearExpiry;
                }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException)
        {
            _failure = ex;
            Console.Error.WriteLine($"[!] {ex.Message}");
            _operation.Cancel();
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _monitor.GetAwaiter().GetResult();
        _stop.Dispose();
        _operation.Dispose();
    }
}
