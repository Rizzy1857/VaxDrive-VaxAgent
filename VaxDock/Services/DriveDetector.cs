using System.IO;
using VaxDrive.VaxAgent.Crypto;

namespace VaxDrive.VaxDock.Services;

public sealed class DriveDetector : IDisposable
{
    private readonly IngestPipeline _pipeline;
    private readonly UsbMalwareGate _usbGate;
    private readonly bool _usbPilotEnabled;
    private readonly CancellationTokenSource _cts = new();

    public event Action? OnIngestCompleted;
    internal event Action<string>? UsbStatusChanged;

    internal DriveDetector(IngestPipeline pipeline, UsbMalwareGate usbGate, bool usbPilotEnabled)
    {
        _pipeline = pipeline;
        _usbGate = usbGate;
        _usbPilotEnabled = usbPilotEnabled;
    }

    public void Start()
    {
        CancellationToken cancellationToken = _cts.Token;
        _ = Task.Run(() => PollDrivesAsync(cancellationToken), cancellationToken);
    }

    private async Task PollDrivesAsync(CancellationToken cancellationToken)
    {
        DockMedia? lastMedia = null;

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                DockMedia? media = DockMedia.Find();
                if (media != lastMedia)
                {
                    lastMedia = media;
                    if (media is null)
                    {
                        UsbStatusChanged?.Invoke("No VAXDRIVE USB connected.");
                    }
                    else if (_usbPilotEnabled)
                    {
                        UsbStatusChanged?.Invoke("VAXDRIVE USB detected. Open Update USB to run pilot checks.");
                    }
                    else
                    {
                        UsbStatusChanged?.Invoke($"USB import pending scan by {_usbGate.ScannerNames}.");
                        string? failure = await _usbGate.RunAsync(media, async (root, token) =>
                        {
                            byte[] mediaToken = HardwareTokenProvider.GetTokenBytes(root, provisionIfMissing: false);
                            byte[] hmacKey = KeyDerivation.DeriveHmacKey(mediaToken);
                            byte[] aesKey = KeyDerivation.DeriveAesKey(mediaToken);

                            var outcome = await _pipeline.RunAsync(root, hmacKey, aesKey, token);
                            UsbStatusChanged?.Invoke(outcome.Aborted
                                ? $"{_usbGate.ScannerNames} reported no detections. Evidence import was incomplete."
                                : $"{_usbGate.ScannerNames} reported no detections. Imported {outcome.Imported} evidence file(s).");
                            OnIngestCompleted?.Invoke();
                        }, cancellationToken);

                        if (failure is not null)
                            UsbStatusChanged?.Invoke($"USB import blocked. {failure} Reinsert the drive to retry.");
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException)
            {
                UsbStatusChanged?.Invoke($"USB import stopped. {ex.Message}");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }

            await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}
