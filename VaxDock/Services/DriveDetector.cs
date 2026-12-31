using System.IO;

namespace VaxDrive.VaxDock.Services;

public sealed class DriveDetector : IDisposable
{
    private readonly Func<DockMedia?> _discover;
    private readonly Func<DockMedia, CancellationToken, Task> _import;
    private readonly bool _usbPilotEnabled;
    private readonly CancellationTokenSource _cts = new();
    private DockMedia? _lastMedia;

    public event Action? OnIngestCompleted;
    internal event Action<string>? UsbStatusChanged;
    internal event Action? PilotMediaDetected;

    internal DriveDetector(IngestPipeline pipeline, UsbMalwareGate usbGate, bool usbPilotEnabled)
    {
        _discover = DockMedia.Find;
        _import = (media, token) => ImportAsync(pipeline, usbGate, media, token);
        _usbPilotEnabled = usbPilotEnabled;
    }

    internal DriveDetector(Func<DockMedia?> discover,
        Func<DockMedia, CancellationToken, Task> import, bool usbPilotEnabled)
    {
        _discover = discover;
        _import = import;
        _usbPilotEnabled = usbPilotEnabled;
    }

    public void Start()
    {
        CancellationToken cancellationToken = _cts.Token;
        _ = Task.Run(() => PollDrivesAsync(cancellationToken), cancellationToken);
    }

    // The same device can return between polls with the same volume and letter.
    // Only a confirmed pilot ejection ends the previously observed connection.
    internal void RemovalConfirmed()
    {
        if (_usbPilotEnabled) Interlocked.Exchange(ref _lastMedia, null);
    }

    internal async Task PollOnceAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DockMedia? media = _discover();
        if (media == Interlocked.Exchange(ref _lastMedia, media))
            return;

        if (media is null)
            UsbStatusChanged?.Invoke("No VAXDRIVE USB connected.");
        else if (_usbPilotEnabled)
            PilotMediaDetected?.Invoke();
        else
            await _import(media, cancellationToken);
    }

    private async Task ImportAsync(IngestPipeline pipeline, UsbMalwareGate usbGate, DockMedia media,
        CancellationToken cancellationToken)
    {
        UsbStatusChanged?.Invoke($"USB import pending scan by {usbGate.ScannerNames}.");
        string? failure = await usbGate.RunAsync(media, async (root, token) =>
        {
            var outcome = await pipeline.RunAsync(root, hmacKey: null, aesKey: null, token);
            UsbStatusChanged?.Invoke(outcome.Aborted
                ? $"{usbGate.ScannerNames} reported no detections. Evidence import was incomplete."
                : $"{usbGate.ScannerNames} reported no detections. Imported {outcome.Imported} evidence file(s).");
            OnIngestCompleted?.Invoke();
        }, cancellationToken);

        if (failure is not null)
            UsbStatusChanged?.Invoke($"USB import blocked. {failure} Reinsert the drive to retry.");
    }

    private async Task PollDrivesAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await PollOnceAsync(cancellationToken);
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException)
                {
                    UsbStatusChanged?.Invoke($"USB import stopped. {ex.Message}");
                }

                await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}
