using System.IO;
using System.Windows;
using System.Windows.Threading;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock.Views;

public partial class PersonalVisitsWindow : Window
{
    private readonly UsbVisitStore _store;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(3) };

    internal PersonalVisitsWindow(UsbVisitStore store)
    {
        App.Session.ConfirmMediaAccess();
        InitializeComponent();
        _store = store;
        _timer.Tick += (_, _) => Refresh();
        Loaded += (_, _) => { Refresh(); _timer.Start(); };
        Closed += (_, _) => _timer.Stop();
    }

    private void Refresh()
    {
        try
        {
            App.Session.ConfirmMediaAccess();
            var visits = _store.PersonalVisits();
            if (Visits.ItemsSource is not IEnumerable<EmployeeVisitSummary> previous || !previous.SequenceEqual(visits))
                Visits.ItemsSource = visits;
            var candidates = DockMedia.FindAll().Take(2).ToArray();
            var connected = candidates.Length == 1 ? _store.ConnectedMedia(candidates[0].VolumePath) : null;
            ConnectedText.Text = candidates.Length switch
            {
                0 => "No VAXDRIVE connected.",
                1 when connected is not null => $"{connected.AssetLabel} ({candidates[0].Root}) - {connected.RegistrationStatus}",
                1 => "Connected USB is unregistered.",
                _ => "Connect exactly one VAXDRIVE."
            };
            var current = visits.FirstOrDefault(visit => visit.ClosedAt is null &&
                (connected is null || visit.MediaId == connected.MediaId));
            RemainingText.Text = current is null ? "No matching personal open visit." :
                $"{current.AssetLabel} - {current.Status} - Remaining {current.Remaining}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException
            or System.Security.SecurityException or InvalidOperationException)
        {
            Visits.ItemsSource = null;
            ConnectedText.Text = "USB visit history unavailable.";
            RemainingText.Text = string.Empty;
        }
    }
}
