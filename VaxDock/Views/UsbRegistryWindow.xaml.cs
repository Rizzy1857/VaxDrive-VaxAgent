using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Data.Sqlite;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Views;

public partial class UsbRegistryWindow : Window
{
    private readonly UsbRegistry _registry;

    internal UsbRegistryWindow(UsbRegistry registry)
    {
        InitializeComponent();
        _registry = registry;
        Registrations.ItemsSource = _registry.List();
    }

    private async void ReviewHold_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (Registrations.SelectedItem is not UsbRegistration selected ||
                _registry.CurrentHold(selected.VolumePath) is not { } hold)
            {
                StatusText.Text = "Select a USB with a current quarantine hold.";
                return;
            }
            string review = Reason.Text.Trim();
            MessageBox.Show(this, hold.Report, "Scanner findings", MessageBoxButton.OK, MessageBoxImage.Warning);
            if (review.Length is < 1 or > 500)
            {
                StatusText.Text = "After remediation, enter the review reason and select Review hold and rescan.";
                return;
            }
            var media = DockMedia.Find();
            if (media is null || media.VolumePath != selected.VolumePath || !DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()))
                throw new IOException("Connect only the selected USB.");
            if (MessageBox.Show(this, "Rescan and release this hold if all configured scanners pass?",
                "Review USB", MessageBoxButton.OKCancel) != MessageBoxResult.OK)
                return;
            IsEnabled = false;
            StatusText.Text = "Rescanning…";
            var failure = await App.UsbGate.RunAsync(media, (_, token) =>
            {
                token.ThrowIfCancellationRequested();
                _registry.ReleaseReviewedHold(media.VolumePath, hold.Id, review);
                return Task.CompletedTask;
            }, CancellationToken.None);
            StatusText.Text = failure ?? "Rescan passed. Reviewed hold released.";
            Registrations.ItemsSource = _registry.List();
        }
        catch (Exception ex) when (ex is IOException or SqliteException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            StatusText.Text = ex.Message;
        }
        finally { IsEnabled = true; }
    }

    private void RegistrationChanged(object sender, SelectionChangedEventArgs e) =>
        RefreshVisitHistory();

    private void RefreshVisitHistory()
    {
        Visits.ItemsSource = null;
        if (Registrations.SelectedItem is not UsbRegistration registration)
            return;
        try
        {
            Visits.ItemsSource = App.UsbVisits?.RecentVisits(registration.Id);
        }
        catch (Exception ex) when (ex is SqliteException or UnauthorizedAccessException or IOException)
        {
            StatusText.Text = $"Visit history unavailable. {ex.Message}";
        }
    }

    private void Enroll_Click(object sender, RoutedEventArgs e) => UpdateRegistry(() =>
    {
        var candidates = DockMedia.FindAll().Take(2).ToArray();
        if (candidates.Length != 1)
            return "Connect exactly one removable drive labeled VAXDRIVE.";

        var media = candidates[0];
        string label = AssetLabel.Text.Trim();
        if (label.Length == 0)
            return "Enter an asset label.";

        if (MessageBox.Show(this, $"Enroll {media.Root} as {label} in this Dock's registry?",
                "Confirm USB enrollment", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
            return "Enrollment canceled.";

        if (!DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()) || !media.IsPresent())
            return "USB selection changed. Connect only the confirmed VAXDRIVE and retry enrollment.";

        return _registry.Enroll(media.VolumePath, label)
            ? "USB enrolled for local pilot checks."
            : "This volume already has a registration.";
    });

    private async void Provision_Click(object sender, RoutedEventArgs e)
    {
        using var cancellation = new CancellationTokenSource();
        void Cancel(object? source, EventArgs args) => cancellation.Cancel();
        Closed += Cancel;
        try
        {
            App.Session.ConfirmRegistrationAccess();
            if (Registrations.SelectedItem is not UsbRegistration { Status: "Active" } selected ||
                App.UsbVisits is not { } visits)
                throw new InvalidDataException("Select an active registration with available visit records.");
            var candidates = DockMedia.FindAll().Take(2).ToArray();
            if (candidates.Length != 1 || candidates[0].VolumePath != selected.VolumePath)
                throw new IOException("Connect only the selected registered VAXDRIVE.");
            var media = candidates[0];
            string? CheckSelection()
            {
                if (!DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()) ||
                    _registry.StatusFor(media.VolumePath) != "Active")
                    return "USB selection or registration changed.";
                return visits.FindReturnVisit(media.VolumePath) is null ? null : "Reconcile the open visit first.";
            }

            if (MessageBox.Show(this, $"Screen {media.Root} and write a signed registration certificate for {selected.Label}?",
                    "Confirm certificate provisioning", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
                return;
            IsEnabled = false;
            StatusText.Text = $"Screening with {App.UsbGate.ScannerNames}…";
            string? failure = await App.UsbGate.RunAsync(media, (_, token) => Task.Run(() =>
            {
                App.Session.ConfirmRegistrationAccess();
                if (!Guid.TryParseExact(selected.Id, "N", out var id))
                    throw new InvalidDataException("Invalid registration ID.");
                byte[] bytes = UsbRegistrationAuthority.Issue(id, media.VolumePath);
                token.ThrowIfCancellationRequested();
                if (CheckSelection() is { } blocked)
                    throw new IOException(blocked);
                new WindowsUsbIssueTarget(media).ProvisionRegistration(bytes);
            }, token), cancellation.Token, CheckSelection);
            StatusText.Text = failure ?? "Registration certificate written and verified. No visit issued.";
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception ex) when (ex is SqliteException or IOException or InvalidDataException or UnauthorizedAccessException
            or System.Security.SecurityException or System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            StatusText.Text = $"Provisioning incomplete. {ex.Message}";
        }
        finally
        {
            Closed -= Cancel;
            IsEnabled = true;
        }
    }

    private async void ReconcileExpired_Click(object sender, RoutedEventArgs e)
    {
        using var cancellation = new CancellationTokenSource();
        void Cancel(object? source, EventArgs args) => cancellation.Cancel();
        Closed += Cancel;
        try
        {
            App.Session.ConfirmRegistrationAccess();
            if (Registrations.SelectedItem is not UsbRegistration { Status: "Active" } selected ||
                App.UsbVisits is not { } visits)
                throw new InvalidDataException("Select an active USB registration.");
            var candidates = DockMedia.FindAll().Take(2).ToArray();
            if (candidates.Length != 1 || !string.Equals(candidates[0].VolumePath, selected.VolumePath, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Connect only the selected registered VAXDRIVE.");
            var media = candidates[0];
            var visit = visits.FindReturnVisit(media.VolumePath) ?? throw new InvalidDataException("No open visit.");
            string reason = Reason.Text.Trim();
            if (reason.Length == 0)
                throw new ArgumentException("Enter a reconciliation reason.");
            if (MessageBox.Show(this, $"Screen and reconcile visit {visit.Id:N} only if it is expired and no evidence exists? No USB files will be removed by this action.",
                "Confirm expired visit reconciliation", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK)
                return;
            IsEnabled = false;
            StatusText.Text = $"Screening with {App.UsbGate.ScannerNames}…";
            string? failure = await App.UsbGate.RunAsync(media, (_, token) => Task.Run(() =>
                UsbReturnImport.CloseExpiredEmptyVisit(visits, media, visit.Id, reason, token), token),
                cancellation.Token, () => DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()) &&
                    _registry.StatusFor(media.VolumePath) == "Active" ? null : "USB selection or registration changed.");
            StatusText.Text = failure ?? "Expired empty visit reconciled. Use Prepare returned USB before checking out again.";
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception ex) when (ex is SqliteException or IOException or InvalidDataException or UnauthorizedAccessException
            or System.Security.SecurityException or ArgumentException)
        {
            StatusText.Text = $"Reconciliation blocked. {ex.Message}";
        }
        finally
        {
            Closed -= Cancel;
            IsEnabled = true;
            Registrations.ItemsSource = _registry.List();
            // The same USB can stay selected even though its visit has just closed.
            RefreshVisitHistory();
        }
    }

    private async void PrepareReturned_Click(object sender, RoutedEventArgs e)
    {
        using var cancellation = new CancellationTokenSource();
        void Cancel(object? source, EventArgs args) => cancellation.Cancel();
        Closed += Cancel;
        try
        {
            App.Session.ConfirmRegistrationAccess();
            if (Registrations.SelectedItem is not UsbRegistration { Status: "Active" } selected ||
                App.UsbVisits is not { } visits)
                throw new InvalidDataException("Select an active USB registration.");
            var candidates = DockMedia.FindAll().Take(2).ToArray();
            if (candidates.Length != 1 || !string.Equals(candidates[0].VolumePath, selected.VolumePath, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Connect only the selected registered VAXDRIVE.");
            var media = candidates[0];
            var closed = visits.ReadClosedMetadata(media.VolumePath)
                ?? throw new InvalidDataException("Reconcile and close the visit before preparing the USB.");
            if (MessageBox.Show(this, $"Screen and remove only the {closed.Files.Count} verified manifest and receipt files for closed visit {closed.VisitId:N}?",
                "Confirm closed visit cleanup", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK)
                return;
            IsEnabled = false;
            StatusText.Text = "Screening the USB before verified cleanup...";
            string? failure = await App.UsbGate.RunAsync(media, (_, token) => Task.Run(() =>
                UsbClosedVisitRetirement.Retire(media, closed.VisitId, visits, _registry, App.Session, token), token),
                cancellation.Token, () => DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()) &&
                    _registry.StatusFor(media.VolumePath) == "Active" ? null : "USB selection or registration changed.");
            StatusText.Text = failure ?? "Closed metadata retired. USB is ready for a new checkout.";
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (Exception ex) when (ex is SqliteException or IOException or InvalidDataException or UnauthorizedAccessException
            or System.Security.SecurityException or ArgumentException or System.Security.Cryptography.CryptographicException)
        {
            StatusText.Text = $"Cleanup blocked or incomplete. {ex.Message}";
        }
        finally
        {
            Closed -= Cancel;
            IsEnabled = true;
            Registrations.ItemsSource = _registry.List();
        }
    }
    private void Retire_Click(object sender, RoutedEventArgs e) => UpdateRegistry(() =>
    {
        if (Registrations.SelectedItem is not UsbRegistration registration)
            return "Select a USB registration.";

        string reason = Reason.Text.Trim();
        if (reason.Length == 0)
            return "Enter a reason.";
        string status = (string)((Button)sender).Tag;
        if (MessageBox.Show(this, $"Mark {registration.Label} as {status.ToLowerInvariant()}?",
                "Confirm status change", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK)
            return "Status change canceled.";

        return _registry.Retire(registration.Id, status, reason)
            ? $"USB marked {status.ToLowerInvariant()}."
            : "The current registration status prevents this change.";
    });

    private void UpdateRegistry(Func<string> operation)
    {
        try
        {
            StatusText.Text = operation();
            Registrations.ItemsSource = _registry.List();
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ArgumentException or System.Security.SecurityException)
        {
            StatusText.Text = ex.Message;
        }
    }
}
