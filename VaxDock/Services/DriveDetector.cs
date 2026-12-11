using System.IO;
using VaxDrive.VaxAgent.Crypto;

namespace VaxDrive.VaxDock.Services;

public sealed class DriveDetector : IDisposable
{
    private readonly IngestPipeline _pipeline;
    private readonly UsbMalwareGate _usbGate;
    private readonly CancellationTokenSource _cts = new();

    public event Action? OnIngestCompleted;
    internal event Action<string>? UsbStatusChanged;

    internal DriveDetector(IngestPipeline pipeline, UsbMalwareGate usbGate)
    {
        _pipeline = pipeline;
        _usbGate = usbGate;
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
                    else
                    {
                        UsbStatusChanged?.Invoke("USB import pending malware scan.");
                        string? failure = await _usbGate.RunAsync(media, async (root, token) =>
                        {
                            byte[] mediaToken = HardwareTokenProvider.GetTokenBytes(root);
                            byte[] hmacKey = KeyDerivation.DeriveHmacKey(mediaToken);
                            byte[] aesKey = KeyDerivation.DeriveAesKey(mediaToken);

                            var outcome = await _pipeline.RunAsync(root, hmacKey, aesKey, token);
                            UsbStatusChanged?.Invoke(outcome.Aborted
                                ? "USB scan completed with no detections. Evidence import was incomplete."
                                : $"USB scan completed with no detections. Imported {outcome.Imported} evidence file(s).");
                            OnIngestCompleted?.Invoke();
                        }, cancellationToken);

                        if (failure is not null)
                            UsbStatusChanged?.Invoke($"USB import blocked. {failure} Reinsert the drive to retry.");
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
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
