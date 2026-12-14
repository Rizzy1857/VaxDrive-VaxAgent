using VaxDrive.VaxDock.Services;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Views;

public partial class DeviceDetail : Window
{
    private readonly string _deviceId;

    public DeviceDetail(string deviceId)
    {
        InitializeComponent();
        _deviceId = deviceId;
        Loaded += DeviceDetail_Loaded;
    }

    private void DeviceDetail_Loaded(object sender, RoutedEventArgs e)
    {
        DeviceIdText.Text = _deviceId;
        RefreshFindings();
        var history = App.ScanRepo.GetScanHistory(_deviceId);
        if (history.Count > 0)
        {
            var latest = history.Last();
            CompletenessText.Text = latest.Completeness;
            DefinitionsAgeText.Text = string.IsNullOrEmpty(latest.DefinitionsPackGenerated) ? "Unknown" : latest.DefinitionsPackGenerated;
            LastScanText.Text = latest.Timestamp;
            ProvenanceText.Text = latest.EnvelopeTrust switch
            {
                ScanRepository.ReceiptVerifiedTrust => "Workstation signature verified",
                "vax2-recipient-only" => "Recipient-encrypted evidence with unverified workstation origin",
                "legacy-self-keyed-vax1" => "Legacy evidence with unverified workstation origin",
                _ => "Evidence provenance unknown"
            };

            // Determine status
            bool isStale = DateTimeOffset.TryParse(latest.Timestamp, out var scanTime) &&
                (DateTimeOffset.UtcNow - scanTime).TotalDays > 30;
            bool isIncomplete = latest.Completeness != "100%";
            bool verified = latest.EnvelopeTrust == ScanRepository.ReceiptVerifiedTrust;

            if (isStale)
            {
                AssessmentStatusText.Text = "STALE";
                AssessmentStatusText.Foreground = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Colors.Gray);
            }
            else if (isIncomplete || !verified || latest.OpenFindingCount > 0)
            {
                AssessmentStatusText.Text = isIncomplete ? "INCOMPLETE" : !verified ? "ORIGIN UNVERIFIED" : "FINDINGS PRESENT";
                AssessmentStatusText.Foreground = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(255, 165, 0)); // Orange
            }
            else
            {
                AssessmentStatusText.Text = "NO ACTIVE FINDINGS";
                AssessmentStatusText.Foreground = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(51, 255, 107)); // Green
            }
        }

        var summaries = App.DeviceRepo.GetDeviceSummaries();
        var currentDevice = System.Linq.Enumerable.FirstOrDefault(summaries, d => d.Id == _deviceId);
        if (currentDevice != null)
        {
            foreach (System.Windows.Controls.ComboBoxItem item in CriticalityCombo.Items)
            {
                if (item.Content.ToString() == currentDevice.AssetCriticality)
                {
                    CriticalityCombo.SelectedItem = item;
                    break;
                }
            }
        }
    }

    private void Criticality_Changed(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (!App.Session.Allows(DockPermission.Triage))
            return;

        if (CriticalityCombo.SelectedItem is System.Windows.Controls.ComboBoxItem selectedItem && selectedItem.Content != null)
        {
            App.DeviceRepo.UpdateAssetCriticality(_deviceId, selectedItem.Content?.ToString() ?? "UNCLASSIFIED");
        }
    }

    private void Suppress_Click(object sender, RoutedEventArgs e)
    {
        if (!App.Session.Allows(DockPermission.Triage))
            return;

        if (FindingsGrid.SelectedItem is FindingDto selectedFinding)
        {
            // Defaulting to 30 days mandatory expiry for MVP
            App.FindingRepo.SuppressFinding(selectedFinding.Id, "Operator Suppressed", 30);
            RefreshFindings();
            MessageBox.Show("Finding suppressed for 30 days.", "Suppressed", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void RefreshFindings()
    {
        var findings = App.FindingRepo.GetByDevice(_deviceId);
        FindingsGrid.ItemsSource = findings;
    }

    private void FindingsGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FindingsGrid.SelectedItem is FindingDto selectedFinding && !string.IsNullOrEmpty(selectedFinding.RemediationId))
        {
            VaxDrive.Models.RemediationCard card = null;

            // Load from definition pack
            string localCacheDir = System.IO.Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ApplicationData), "VaxDock", "definitions");
            if (System.IO.Directory.Exists(localCacheDir))
            {
                var latestPackFile = new System.IO.DirectoryInfo(localCacheDir)
                                    .GetFiles("definitions_*.json")
                                    .OrderByDescending(f => f.LastWriteTime)
                                    .FirstOrDefault();
                if (latestPackFile != null)
                {
                    try
                    {
                        var pack = new VaxDrive.VaxDock.Services.DefinitionLoader().LoadAndValidate(latestPackFile.FullName);
                        card = pack?.RemediationCards.FirstOrDefault(c => c.Id == selectedFinding.RemediationId);
                    }
                    catch { /* ignore */ }
                }
            }

            if (card == null)
            {
                // Fallback stub if pack not found or card missing
                card = new VaxDrive.Models.RemediationCard {
                    Id = selectedFinding.RemediationId,
                    Title = "What is the risk: " + selectedFinding.CveId,
                    Status = "Definition Missing",
                    Steps = new System.Collections.Generic.List<VaxDrive.Models.RemediationStep> {
                        new VaxDrive.Models.RemediationStep { StepNumber = 1, Text = "Please run a definition sync to view full remediation steps." }
                    }
                };
            }
            
            var cardView = new RemediationCardView(selectedFinding.Id, card);
            cardView.Owner = this;
            cardView.ShowDialog();
            
            // Refresh DB states
            RefreshFindings();
        }
    }

    private void ExportCsv_Click(object sender, RoutedEventArgs e)
    {
        if (!App.Session.Allows(DockPermission.Export))
            return;

        var sfd = new Microsoft.Win32.SaveFileDialog
        {
            Filter = "CSV files (*.csv)|*.csv",
            FileName = $"VaxDrive_{_deviceId}_Findings.csv"
        };
        if (sfd.ShowDialog() == true)
        {
            var exporter = new VaxDrive.VaxDock.Services.ExportService();
            exporter.ExportDeviceCsv(_deviceId, sfd.FileName);
            MessageBox.Show($"Exported CSV to {sfd.FileName}", "Export Complete");
        }
    }

    private void ExportPdf_Click(object sender, RoutedEventArgs e)
    {
        if (!App.Session.Allows(DockPermission.Export))
            return;

        var exporter = new VaxDrive.VaxDock.Services.ExportService();
        // Uses PrintDialog to "print to PDF" per the roadmap
        exporter.ExportDevicePdf(_deviceId, string.Empty);
    }
}
