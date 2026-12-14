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

    private void RegistrationChanged(object sender, SelectionChangedEventArgs e)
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

        if (!media.IsPresent())
            return "The selected USB changed before enrollment.";

        return _registry.Enroll(media.VolumePath, label)
            ? "USB enrolled for local pilot checks."
            : "This volume already has a registration.";
    });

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
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            StatusText.Text = ex.Message;
        }
    }
}
