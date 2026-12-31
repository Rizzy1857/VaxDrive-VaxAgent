using System;
using System.Linq;
using System.IO;
using VaxDrive.Shared.Definitions;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Services;
using System.Windows;
using System.Windows.Input;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Views;

public partial class Dashboard : Window
{
    private CancellationTokenSource? _usbReturnCancellation;
    private UsbRemovalWindow? _confirmedRemoval;
    private string UpdateAction => EmployeeUpdate.Visibility == Visibility.Visible ? "Update or return USB" : "Update USB";
    private bool _closed;
    private bool _isCadenceAlertDismissed = false;

    public Dashboard()
    {
        InitializeComponent();
        UsbRegistryButton.Visibility = App.UsbPilotEnabled && App.Session.Allows(DockPermission.ManageRegistration)
            ? Visibility.Visible : Visibility.Collapsed;
        if (App.Session.Managed && App.Session.Allows(DockPermission.ViewSignInHistory))
            SignInHistoryButton.Visibility = Visibility.Visible;
        UsbCheckoutButton.Visibility = App.UsbPilotEnabled && App.Session.Allows(DockPermission.MaintainMedia)
            ? Visibility.Visible : Visibility.Collapsed;
        PersonalVisitsButton.Visibility = UsbCheckoutButton.Visibility;
        if (!App.Session.Allows(DockPermission.Intelligence))
            ApiSettings.Visibility = Visibility.Collapsed;
        if (!App.Session.Allows(DockPermission.Review))
        {
            DeviceFilters.Visibility = DevicesGrid.Visibility = RiskSummary.Visibility = Visibility.Collapsed;
            ActionCards.Visibility = Visibility.Collapsed;
            EmployeeUpdate.Visibility = UsbCheckoutButton.Visibility;
        }
        EmployeeAccountText.Text = $"Signed in as {App.Session.Name}";
        EmployeeRolesText.Text = $"Dock roles: {App.Session.RoleSummary}";
        SignOutButton.Visibility = Visibility.Visible;
        Loaded += Dashboard_Loaded;
        App.Detector.OnIngestCompleted += OnIngestCompleted;
        App.Detector.UsbStatusChanged += OnUsbStatusChanged;
        App.Detector.PilotMediaDetected += OnPilotMediaDetected;
        Closed += (_, _) =>
        {
            _closed = true;
            _usbReturnCancellation?.Cancel();
            App.Detector.OnIngestCompleted -= OnIngestCompleted;
            App.Detector.UsbStatusChanged -= OnUsbStatusChanged;
            App.Detector.PilotMediaDetected -= OnPilotMediaDetected;
        };
    }

    private void PersonalVisits_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            App.Session.ConfirmMediaAccess();
            if (App.UsbVisits is { } visits)
                new PersonalVisitsWindow(visits) { Owner = this }.ShowDialog();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or Microsoft.Data.Sqlite.SqliteException)
        {
            UsbStatusText.Text = $"Personal visit history unavailable. {ex.Message}";
        }
    }
    private void SignOut_Click(object sender, RoutedEventArgs e)
    {
        ((App)Application.Current).SignOutOfDock();
    }

    private void SignInHistory_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            new DockSignInHistoryWindow(App.Session) { Owner = this }.ShowDialog();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        {
            MessageBox.Show(this, "Dock could not open sign-in history.", "Sign-in history",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void Dashboard_Loaded(object sender, RoutedEventArgs e)
    {
        RefreshData();
    }

    private void OnUsbStatusChanged(string status) =>
        _ = Dispatcher.InvokeAsync(() =>
        {
            // A removal notification may arrive while the operator is reading
            // the result. Preserve the issued/closed visit status in that case.
            if (!_closed && _usbReturnCancellation is null) UsbStatusText.Text = status;
        });

    private void OnPilotMediaDetected() =>
        _ = Dispatcher.InvokeAsync(() =>
        {
            if (_closed || (_usbReturnCancellation is not null && _confirmedRemoval is null)) return;
            // A previous connection's confirmation can never authorize unplugging this one.
            _confirmedRemoval?.Close();
            UsbScanDetails.Text = string.Empty;
            UsbStatusText.Text = $"VAXDRIVE USB detected. Keep it connected. Select {UpdateAction} to run checks.";
        });

    private void OnIngestCompleted()
    {
        // TRAP AVOIDED: Dispatcher.InvokeAsync used to update UI from background thread
        Dispatcher.InvokeAsync(RefreshData);
    }

    private void RefreshData()
    {
        if (!App.Session.Allows(DockPermission.Review))
            return;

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
        if (!App.Session.Allows(DockPermission.Export))
            return;

        string path = System.IO.Path.Combine(System.AppDomain.CurrentDomain.BaseDirectory, "FindingsExport.csv");
        var exporter = new VaxDrive.VaxDock.Services.ExportService();
        exporter.ExportFindingsCsv(path);
        MessageBox.Show($"Exported to {path}", "Export Complete");
    }

    private void ActionCards_InstallClicked(object sender, EventArgs e)
    {
        new InstallDefinitionsWindow { Owner = this }.ShowDialog();
    }

    private async void ActionCards_SyncClicked(object sender, EventArgs e)
    {
        if (!App.Session.Allows(DockPermission.Intelligence))
            return;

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
        if (!App.Session.Allows(DockPermission.Intelligence))
            return;

        var syncedWindow = new SyncedDefinitions();
        syncedWindow.Owner = this;
        syncedWindow.ShowDialog();
    }

    private async void ActionCards_PrepareClicked(object sender, EventArgs e)
    {
        if (!App.Session.Allows(DockPermission.MaintainMedia))
            return;

        if (App.UsbPilotEnabled)
        {
            await CheckPilotUsbAsync();
            return;
        }

        if (App.Session.Managed && !App.Session.Allows(DockPermission.Publish))
            return;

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
        if (!App.Session.Allows(DockPermission.ManageRegistration))
            return;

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

    private async void EmployeeUpdate_Click(object sender, RoutedEventArgs e) => await CheckPilotUsbAsync();

    private async void UsbCheckout_Click(object sender, RoutedEventArgs e) => await CheckPilotUsbAsync(checkout: true);

    private async Task CheckPilotUsbAsync(bool checkout = false)
    {
        if (_closed || _usbReturnCancellation is not null)
            return;

        using var cancellation = new CancellationTokenSource();
        _usbReturnCancellation = cancellation;
        ActionCards.IsEnabled = UsbCheckoutButton.IsEnabled = EmployeeUpdate.IsEnabled = UsbRegistryButton.IsEnabled = false;
        bool attemptedReturn = false;
        try
        {
            UsbScanDetails.Text = string.Empty;
            DockSession session = App.Session;
            session.ConfirmMediaAccess();
            DockMedia[] candidates = DockMedia.FindAll().Take(2).ToArray();
            if (candidates.Length != 1)
            {
                UsbStatusText.Text = candidates.Length == 0
                    ? "Connect one VAXDRIVE USB for the pilot check."
                    : "Use Windows Safely Remove Hardware for the other VAXDRIVE and wait for confirmation before unplugging it.";
                return;
            }

            DockMedia media = candidates[0];
            var registry = App.UsbRegistrations ?? throw new InvalidDataException("USB registry unavailable.");
            string? registrationStatus = registry.StatusFor(media.VolumePath);
            if (registrationStatus != "Active")
            {
                UsbStatusText.Text = registrationStatus is null
                    ? "USB is unregistered. Open USB registrations to enroll it."
                    : $"USB check blocked. Registration is {registrationStatus.ToLowerInvariant()}.";
                return;
            }
            var visits = App.UsbVisits ?? throw new InvalidDataException("USB visit records are unavailable.");
            Guid? confirmedVisit = visits.FindReturnVisit(media.VolumePath)?.Id;
            if (checkout && confirmedVisit is not null)
            {
                UsbStatusText.Text = "This USB has an open visit. Use Update USB to reconcile it before checkout.";
                return;
            }
            var checkoutPolicy = checkout ? UsbCheckout.ReadPolicy() : null;
            var pending = visits.PendingCleanup(media.VolumePath);
            UsbClosureCheckpoint? closure = pending.Count == 0 ? visits.FindClosureCheckpoint(media.VolumePath) : null;
            if (pending.Any(item => item.VisitId != confirmedVisit) ||
                (closure is not null && closure.VisitId != confirmedVisit))
                throw new InvalidDataException("The visit changed. Review the USB again.");

            string prompt = checkout
                ? $"Check out {media.Root} to workstation {checkoutPolicy!.WorkstationId:D}? Dock will screen the drive and verify the registration and definitions before writing a signed visit valid for up to {checkoutPolicy.DurationMinutes} minutes."
                : confirmedVisit is null
                ? $"No open visit for {media.Root}. Verify registration, layout and signed definitions after screening?\n\nYes saves the verified sequence on this Dock and blocks older definitions. Choose No for screening only. Neither option issues a visit. Managed antivirus isolation may remove detected files."
                : closure is not null
                ? $"Close visit {closure.VisitId:N}? Confirm all expected results are accounted for by its {closure.Sequence} archived and retired result(s). Dock will screen the drive and recheck the returned receipts."
                : pending.Count == 0
                ? $"Scan {media.Root} and archive verified evidence for visit {confirmedVisit:N}?"
                : $"Scan {media.Root} for visit {confirmedVisit:N}, archive verified evidence, and retire {pending.Count} previously archived result file(s)?";
            if (checkout || confirmedVisit is not null)
                prompt += "\n\nManaged antivirus isolation may remove detected files.";
            if (session.Managed)
                prompt += $"\n\nContinue as {session.Name}?";

            var confirmation = MessageBox.Show(this, prompt,
                checkout ? "Check out USB" : "Update USB", !checkout && confirmedVisit is null ? MessageBoxButton.YesNoCancel : MessageBoxButton.OKCancel,
                MessageBoxImage.Question, MessageBoxResult.Cancel);
            if (confirmation is not (MessageBoxResult.OK or MessageBoxResult.Yes or MessageBoxResult.No))
                return;
            Guid? checkMediaId = checkout || confirmation == MessageBoxResult.Yes ? registry.ActiveMediaId(media.VolumePath) : null;
            VaxDrive.Shared.Usb.UsbIssue? issued = null;
            DateTimeOffset? registrationExpiry = null;
            UsbDefinitionInventory? inventory = null;

            cancellation.Token.ThrowIfCancellationRequested();
            CancelUsbReturnButton.Visibility = Visibility.Visible;
            UsbScanProgress.Visibility = Visibility.Visible;
            UsbScanDetails.Text = string.Empty;
            var progress = new Progress<string>(message =>
            {
                if (!_closed && _usbReturnCancellation == cancellation)
                    UsbScanDetails.Text += message + Environment.NewLine;
            });
            UsbStatusText.Text = $"USB pilot check pending scan by {App.UsbGate.ScannerNames}.";
            string? accessCode = null;
            int retired = 0;
            int archived = 0;
            string? CheckAuthorization()
            {
                if (!DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()))
                    return "The selected USB is no longer the only connected VAXDRIVE USB.";

                return registry?.StatusFor(media.VolumePath) == "Active"
                    ? null
                    : "USB registration is no longer active.";
            }

            attemptedReturn = true;
            string? failure = await App.UsbGate.RunAsync(media, (_, token) => Task.Run(() =>
            {
                token.ThrowIfCancellationRequested();
                session.ConfirmMediaAccess();
                if (CheckAuthorization() is { } blocked)
                    throw new UnauthorizedAccessException(blocked);
                if (checkoutPolicy is not null && checkMediaId is Guid checkoutMediaId)
                {
                    issued = UsbCheckout.Issue(visits, new WindowsUsbIssueTarget(media), checkoutMediaId,
                        checkoutPolicy, session, token, out accessCode);
                    return;
                }
                archived = UsbReturnImport.Import(visits, media, confirmedVisit, token, closure);
                if (checkMediaId is Guid mediaId)
                {
                    var target = new WindowsUsbIssueTarget(media);
                    registrationExpiry = UsbRegistrationAuthority.CheckRegistration(mediaId, target);
                    inventory = target.VerifyDefinitions(DateTimeOffset.UtcNow);
                    token.ThrowIfCancellationRequested();
                    if (registry.ActiveMediaId(media.VolumePath) != mediaId || visits.FindReturnVisit(media.VolumePath) is not null)
                        throw new InvalidDataException("Registration or visit changed. Repeat the check.");
                    visits.AcceptVerifiedDefinitions(inventory);
                }

                foreach (PendingUsbCleanup item in pending)
                {
                    token.ThrowIfCancellationRequested();
                    if (CheckAuthorization() is { } retirementBlocked)
                        throw new UnauthorizedAccessException(retirementBlocked);
                    UsbResultRetirement.Retire(visits, media, item);
                    retired++;
                }
            }, token), cancellation.Token, CheckAuthorization, progress, registry.RecordIsolation);
            if (issued is not null && failure is null)
            {
                bool saved = !_closed && new UsbVisitCodeWindow(accessCode!, issued.ExpiresAt)
                {
                    Owner = this
                }.ShowDialog() == true;
                accessCode = null;
                UsbStatusText.Text = saved
                    ? $"Visit {issued.VisitId:N} issued to workstation {issued.WorkstationId:D}. Expires {issued.ExpiresAt:u}."
                    : "Visit issued. The code dialog was dismissed. No ejection requested. Keep the drive at Dock for review.";
                if (saved) await EjectAsync(media, UsbOperation.Checkout);
                return;
            }
            cancellation.Token.ThrowIfCancellationRequested();
            if (failure is null && registry?.StatusFor(media.VolumePath) != "Active")
                failure = "USB registration changed during the scan.";

            if (failure is null && registrationExpiry is DateTimeOffset expiry && inventory is not null)
            {
                UsbStatusText.Text = $"Screening passed. Registration expires {expiry:u}. Verified definitions {inventory.PackVersion}, sequence {inventory.Sequence}. No visit issued.";
                return;
            }
            if (failure is not null)
            {
                UsbScanDetails.Text = failure;
                UsbStatusText.Text = "USB blocked. Review the scanner details above.";
            }
            else if (confirmedVisit is null)
            {
                UsbStatusText.Text = $"{App.UsbGate.ScannerNames} reported no detections. Screening only. No visit issued.";
            }
            else if (closure is not null)
            {
                UsbStatusText.Text = $"Visit {closure.VisitId:N} closed. The cleared reservation is available for a future issue.";
                await EjectAsync(media, UsbOperation.Closure);
            }
            else
            {
                UsbStatusText.Text = (archived, retired) switch
                {
                    (> 0, _) => $"Archived {archived} new result(s). Keep the USB connected. Select {UpdateAction} again to review removal of the archived USB copies.",
                    (_, > 0) => $"Removed {retired} archived USB result(s). Keep the USB connected. Select {UpdateAction} again to review visit closure.",
                    _ => "No new results were archived. Check the visit history before continuing."
                };
            }
        }
        catch (VaxDrive.Shared.Definitions.DefinitionPackValidationException ex)
        {
            UsbStatusText.Text = $"Definition verification failed. {ex.Message}";
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            if (!_closed)
                UsbStatusText.Text = "USB operation canceled. Check the current visit status before retrying.";
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException or System.Security.SecurityException)
        {
            UsbStatusText.Text = $"USB pilot check failed. {ex.Message}";
        }
        finally
        {
            _usbReturnCancellation = null;
            if (!_closed)
            {
                UsbScanProgress.Visibility = Visibility.Collapsed;
                CancelUsbReturnButton.Visibility = Visibility.Collapsed;
                CancelUsbReturnButton.IsEnabled = true;
                ActionCards.IsEnabled = UsbCheckoutButton.IsEnabled = EmployeeUpdate.IsEnabled = UsbRegistryButton.IsEnabled = true;
                if (attemptedReturn)
                    RefreshData();
            }
        }
    }

    private async Task EjectAsync(DockMedia media, UsbOperation operation)
    {
        if (_closed) return;
        CancelUsbReturnButton.Visibility = Visibility.Collapsed;
        var eject = new UsbEjection(media.Root, media.VolumePath);
        var session = App.Session;
        UsbRemovalResult Request()
        {
            // The code or retry dialog may have stayed open across a policy
            // change. A denied removal does not undo the committed visit.
            try { session.ConfirmMediaAccess(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                return new(UsbRemovalStatus.Denied, "Dock permissions", ex.HResult);
            }
            return eject.Request();
        }
        while (!_closed)
        {
            UsbScanProgress.Visibility = Visibility.Visible;
            UsbScanDetails.Text = "Requesting safe removal. Keep the USB connected…";
            var result = await Task.Run(() => UsbRemovalLog.Record(operation, Request()));
            if (_closed) return;
            UsbScanProgress.Visibility = Visibility.Collapsed;
            var dialog = new UsbRemovalWindow(operation, result) { Owner = this };
            if (result.Confirmed)
            {
                // Keep permission to unplug in the live confirmation only.
                UsbScanDetails.Text = string.Empty;
                App.Detector.RemovalConfirmed();
                _confirmedRemoval = dialog;
                try { dialog.ShowDialog(); }
                finally { _confirmedRemoval = null; }
                return;
            }
            UsbScanDetails.Text = result.Message + Environment.NewLine + result.Diagnostic;
            if (dialog.ShowDialog() != true || !result.CanRetry) return;
        }
    }

    private void CancelUsbReturn_Click(object sender, RoutedEventArgs e)
    {
        CancelUsbReturnButton.IsEnabled = false;
        _usbReturnCancellation?.Cancel();
    }

    private void Filter_Changed(object sender, RoutedEventArgs e)
    {
        if (!App.Session.Allows(DockPermission.Review))
            return;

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
        if (!App.Session.Allows(DockPermission.Review))
            return;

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
