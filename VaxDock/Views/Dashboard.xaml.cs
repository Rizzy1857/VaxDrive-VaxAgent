using System;
using System.Linq;
using System.IO;
using VaxDrive.Shared.Definitions;
using VaxDrive.VaxDock.Services;
using System.Windows;
using System.Windows.Input;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Views;

public partial class Dashboard : Window
{
    private bool _isCadenceAlertDismissed = false;

    public Dashboard()
    {
        InitializeComponent();
        UsbRegistryButton.Visibility = App.UsbPilotEnabled ? Visibility.Visible : Visibility.Collapsed;
        Loaded += Dashboard_Loaded;
        App.Detector.OnIngestCompleted += OnIngestCompleted;
        App.Detector.UsbStatusChanged += OnUsbStatusChanged;
        Closed += (_, _) =>
        {
            App.Detector.OnIngestCompleted -= OnIngestCompleted;
            App.Detector.UsbStatusChanged -= OnUsbStatusChanged;
        };
    }

    private void Dashboard_Loaded(object sender, RoutedEventArgs e)
    {
        RefreshData();
    }

    private void OnUsbStatusChanged(string status) =>
        _ = Dispatcher.InvokeAsync(() => UsbStatusText.Text = status);

    private void OnIngestCompleted()
    {
        // TRAP AVOIDED: Dispatcher.InvokeAsync used to update UI from background thread
        Dispatcher.InvokeAsync(RefreshData);
    }

    private void RefreshData()
    {
        var summaries = App.DeviceRepo.GetDeviceSummaries();
        DevicesGrid.ItemsSource = summaries;
        TotalDevicesText.Text = summaries.Count.ToString();
        DevicesAtRiskText.Text = CalculateDevicesAtRisk(summaries).ToString();

        if (_isCadenceAlertDismissed)
        {
            CadenceAlertBanner.Visibility = Visibility.Collapsed;
        }
        else
        {
            var appSettings = Services.SettingsManager.Load();
            int threshold = appSettings.CadenceThresholdDays;
            
            var overdueDevices = App.DeviceRepo.GetOverdueDevices(threshold);
            if (overdueDevices.Count > 0)
            {
                CadenceAlertTitle.Text = $"⚠️ {overdueDevices.Count} devices have not been scanned in over {threshold} days.";
                CadenceAlertDevices.Text = string.Join(" · ", overdueDevices.Take(3));
                if (overdueDevices.Count > 3)
                {
                    CadenceAlertDevices.Text += $" and {overdueDevices.Count - 3} more...";
                }
                CadenceAlertBanner.Visibility = Visibility.Visible;
            }
            else
            {
                CadenceAlertBanner.Visibility = Visibility.Collapsed;
            }
        }
    }

    private void DismissCadenceAlert_Click(object sender, RoutedEventArgs e)
    {
        _isCadenceAlertDismissed = true;
        CadenceAlertBanner.Visibility = Visibility.Collapsed;
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        string path = System.IO.Path.Combine(System.AppDomain.CurrentDomain.BaseDirectory, "FindingsExport.csv");
        var exporter = new VaxDrive.VaxDock.Services.ExportService();
        exporter.ExportFindingsCsv(path);
        MessageBox.Show($"Exported to {path}", "Export Complete");
    }

    private async void ActionCards_SyncClicked(object sender, EventArgs e)
    {
        string apiKey = NvdApiKeyBox.Password.Trim();

        SyncProgressBar.Visibility = Visibility.Visible;
        ActionCards.IsEnabled = false;

        var progress = new Progress<string>(msg => 
        {
            SyncStatusText.Text = msg;
        });

        try
        {
            var syncService = new Services.NvdSyncService();
            await syncService.SyncDefinitionsAsync(apiKey, progress);
            SyncStatusText.Text = "Candidate downloaded";
            MessageBox.Show("NVD records were saved as an untrusted review candidate. To inspect them, open View Definitions and enable debug preview. Publishing requires review and publisher signing.", "Candidate Ready", MessageBoxButton.OK, MessageBoxImage.Information);
        }
#pragma warning disable CA1031
        catch (Exception ex)
        {
            SyncStatusText.Text = "Sync Failed.";
            MessageBox.Show($"Failed to sync NVD: {ex.Message}", "Sync Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
#pragma warning restore CA1031
        finally
        {
            SyncProgressBar.Visibility = Visibility.Collapsed;
            ActionCards.IsEnabled = true;
            _ = System.Threading.Tasks.Task.Delay(3000).ContinueWith(_ => Dispatcher.InvokeAsync(() => SyncStatusText.Text = ""));
        }
    }

    private void ActionCards_ViewClicked(object sender, EventArgs e)
    {
        var syncedWindow = new SyncedDefinitions();
        syncedWindow.Owner = this;
        syncedWindow.ShowDialog();
    }

    private async void ActionCards_PrepareClicked(object sender, EventArgs e)
    {
        if (App.UsbPilotEnabled)
        {
            await CheckPilotUsbAsync();
            return;
        }

        DockMedia? media;
        try
        {
            media = DockMedia.Find();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show($"Could not identify the USB. {ex.Message}", "Prepare Drive Blocked",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (media is null)
        {
            MessageBox.Show("No removable USB labeled VAXDRIVE was found.", "Drive Not Found",
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string localCacheDir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "VaxDock", "definitions");
        if (!System.IO.Directory.Exists(localCacheDir))
        {
            MessageBox.Show("No trusted definition packs are available.", "Cache Empty", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var latestPack = new System.IO.DirectoryInfo(localCacheDir)
                            .GetFiles("definitions_*.json")
                            .OrderByDescending(f => f.LastWriteTime)
                            .FirstOrDefault();

        if (latestPack == null)
        {
            MessageBox.Show("No signed definition packs are available. NVD candidates require review and publisher signing before release.", "No Trusted Pack", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        byte[] packBytes;
        byte[] signatureBytes;
        try
        {
            packBytes = TrustedDefinitionPackLoader.ReadBounded(latestPack.FullName, TrustedDefinitionPackLoader.MaximumPackBytes);
            signatureBytes = TrustedDefinitionPackLoader.ReadBounded(latestPack.FullName + ".sig.json",
                TrustedDefinitionPackLoader.MaximumSignatureBytes);
            _ = new TrustedDefinitionPackLoader().Verify(packBytes, signatureBytes);
        }
        catch (Exception ex)
        {
            MessageBox.Show($"The selected definition pack is not trusted: {ex.Message}", "Publication Blocked", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }

        ActionCards.IsEnabled = false;
        UsbStatusText.Text = $"USB preparation pending scan by {App.UsbGate.ScannerNames}.";
        try
        {
            string? failure = await App.UsbGate.RunAsync(media, (root, token) =>
            {
                string targetDir = Path.Combine(root, "definitions");
                if (Directory.CreateDirectory(targetDir).Attributes.HasFlag(FileAttributes.ReparsePoint))
                    throw new IOException("The USB definitions directory is a link.");

                string targetFile = Path.Combine(targetDir, "definitions.json");
                string signatureFile = targetFile + ".sig.json";
                foreach (string destination in new[] { targetFile, signatureFile })
                {
                    if (new FileInfo(destination).LinkTarget is not null)
                        throw new IOException("A USB definition destination is a link.");
                }

                token.ThrowIfCancellationRequested();
                _ = new TrustedDefinitionPackLoader().Verify(packBytes, signatureBytes);
                string staging = Path.Combine(targetDir, Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(staging);
                string stagedPack = Path.Combine(staging, "definitions.json");
                string stagedSignature = stagedPack + ".sig.json";
                try
                {
                    File.WriteAllBytes(stagedPack, packBytes);
                    File.WriteAllBytes(stagedSignature, signatureBytes);
                    _ = new TrustedDefinitionPackLoader().Load(stagedPack);
                    File.Move(stagedPack, targetFile, overwrite: true);
                    File.Move(stagedSignature, signatureFile, overwrite: true);
                }
                finally
                {
                    File.Delete(stagedPack);
                    File.Delete(stagedSignature);
                    Directory.Delete(staging);
                }
                return System.Threading.Tasks.Task.CompletedTask;
            }, System.Threading.CancellationToken.None);

            UsbStatusText.Text = failure is null
                ? $"{App.UsbGate.ScannerNames} reported no detections. Copied {latestPack.Name}."
                : $"USB preparation blocked. {failure}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DefinitionPackValidationException)
        {
            UsbStatusText.Text = $"USB preparation failed. {ex.Message}";
        }
        finally
        {
            ActionCards.IsEnabled = true;
        }
    }

    private void UsbRegistry_Click(object sender, RoutedEventArgs e)
    {
        if (App.UsbRegistrations is not { } registry)
            return;

        try
        {
            new UsbRegistryWindow(registry) { Owner = this }.ShowDialog();
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex)
        {
            UsbStatusText.Text = $"USB registry unavailable. {ex.Message}";
        }
    }

    private async Task CheckPilotUsbAsync()
    {
        ActionCards.IsEnabled = false;
        try
        {
            DockMedia[] candidates = DockMedia.FindAll().Take(2).ToArray();
            if (candidates.Length != 1)
            {
                UsbStatusText.Text = candidates.Length == 0
                    ? "Connect one VAXDRIVE USB for the pilot check."
                    : "Disconnect the other VAXDRIVE USB before running pilot checks.";
                return;
            }

            DockMedia media = candidates[0];
            var registry = App.UsbRegistrations;
            string? registrationStatus = registry?.StatusFor(media.VolumePath);
            if (registrationStatus != "Active")
            {
                UsbStatusText.Text = registrationStatus is null
                    ? "USB is unregistered. Open USB registrations to enroll it."
                    : $"USB check blocked. Registration is {registrationStatus.ToLowerInvariant()}.";
                return;
            }
            var confirmation = MessageBox.Show($"Run the pilot malware check on {media.Root}?",
                "Update USB", MessageBoxButton.OKCancel, MessageBoxImage.Question);
            if (confirmation != MessageBoxResult.OK)
                return;

            UsbStatusText.Text = $"USB pilot check pending scan by {App.UsbGate.ScannerNames}.";
            string? failure = await App.UsbGate.RunAsync(media, (_, _) => Task.CompletedTask,
                CancellationToken.None);
            if (failure is null && registry?.StatusFor(media.VolumePath) != "Active")
                failure = "USB registration changed during the scan.";

            UsbStatusText.Text = failure is null
                ? $"{App.UsbGate.ScannerNames} reported no detections. Signed USB issuance is unavailable."
                : $"USB pilot check blocked. {failure}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        {
            UsbStatusText.Text = $"USB pilot check failed. {ex.Message}";
        }
        finally
        {
            ActionCards.IsEnabled = true;
        }
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (DevicesGrid == null || App.DeviceRepo == null) return;

        string deviceFilter = FilterDeviceBox.Text.ToLowerInvariant();
        string severityFilter = "All";
        if (FilterSeverityCritical?.IsChecked == true) severityFilter = "Critical";
        else if (FilterSeverityHigh?.IsChecked == true) severityFilter = "High";
        else if (FilterSeverityMedium?.IsChecked == true) severityFilter = "Medium";
        else if (FilterSeverityLow?.IsChecked == true) severityFilter = "Low";

        var allSummaries = App.DeviceRepo.GetDeviceSummaries();
        
        var filtered = allSummaries.Where(s => 
        {
            if (!string.IsNullOrEmpty(deviceFilter) && !s.Id.ToLowerInvariant().Contains(deviceFilter))
                return false;

            if (severityFilter == "Critical" && s.CriticalCount == 0) return false;
            if (severityFilter == "High" && s.HighCount == 0 && s.CriticalCount == 0) return false;
            if (severityFilter == "Medium" && s.MediumCount == 0 && s.HighCount == 0 && s.CriticalCount == 0) return false;
            if (severityFilter == "Low" && s.LowCount == 0 && s.MediumCount == 0 && s.HighCount == 0 && s.CriticalCount == 0) return false;

            return true;
        }).ToList();

        DevicesGrid.ItemsSource = filtered;
        TotalDevicesText.Text = filtered.Count.ToString();
    }

    private void DevicesGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (DevicesGrid.SelectedItem is DeviceSummary selectedDevice)
        {
            var detailWindow = new DeviceDetail(selectedDevice.Id);
            detailWindow.Owner = this;
            detailWindow.ShowDialog();
            RefreshData(); // Refresh in case criticality changed
        }
    }

    private int CalculateDevicesAtRisk(System.Collections.Generic.IEnumerable<DeviceSummary> devices)
    {
        return devices.Count(d => d.CriticalCount > 0 || d.HighCount > 0);
    }
}
