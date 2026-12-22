using System;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock;

public partial class App : Application
{
    private readonly System.Windows.Threading.DispatcherTimer _accessCheck = new()
    {
        Interval = TimeSpan.FromSeconds(5)
    };
    private bool _databaseInitialized;
    private bool _watchingWindowsSession;
    private long? _signInId;
    private string? _sessionEndReason;
    internal static DockSession Session { get; private set; } = null!;
    public static ScanRepository ScanRepo { get; private set; } = null!;
    public static DeviceRepository DeviceRepo { get; private set; } = null!;
    public static FindingRepository FindingRepo { get; private set; } = null!;
    public static QuarantineService Quarantine { get; private set; } = null!;
    public static IngestPipeline Pipeline { get; private set; } = null!;
    internal static bool UsbPilotEnabled { get; } = Environment.GetEnvironmentVariable("VAXDOCK_USB_PILOT") != "0";
    internal static UsbRegistry? UsbRegistrations { get; private set; }
    internal static UsbVisitStore? UsbVisits { get; private set; }
    internal static UsbMalwareGate UsbGate { get; } = new();
    public static DriveDetector Detector { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        try
        {
            Session = DockSession.Open();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            MessageBox.Show(ex.Message, "Dock access denied", MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(1);
            return;
        }

        SystemEvents.SessionSwitch += OnWindowsSessionSwitch;
        _watchingWindowsSession = true;

        if (new Views.DockSignInWindow(Session).ShowDialog() != true)
        {
            Shutdown();
            return;
        }

        if (!HasCurrentAccess())
        {
            Shutdown(1);
            return;
        }

        _accessCheck.Tick += CheckSessionAccess;
        _accessCheck.Start();

        string dbPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "VaxDrive.db");
        DatabaseBootstrap.Initialize(dbPath);
        _databaseInitialized = true;
        try
        {
            _signInId = DockSignInHistory.Record(Session);
        }
        catch (Microsoft.Data.Sqlite.SqliteException)
        {
            MessageBox.Show("Dock could not save this sign-in. Contact your Dock administrator.",
                "Sign-in unavailable", MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(1);
            return;
        }
        if (UsbPilotEnabled)
        {
            UsbRegistrations = new UsbRegistry(dbPath, Session);
            UsbGate.RecordDetection = UsbRegistrations.Hold;
            UsbGate.ConfigureClamIsolation(UsbRegistrations);
            UsbVisits = new UsbVisitStore(dbPath, Session);
        }

        Quarantine = new QuarantineService();
        ScanRepo = new ScanRepository();
        DeviceRepo = new DeviceRepository();
        FindingRepo = new FindingRepository();
        
        Pipeline = new IngestPipeline(ScanRepo, Quarantine);
        Detector = new DriveDetector(Pipeline, UsbGate, UsbPilotEnabled);

        // Managed sessions use explicit maintenance actions before any media import.
        if (!Session.Managed || UsbPilotEnabled)
            Detector.Start();

        MainWindow = new Views.Dashboard();
        ShutdownMode = ShutdownMode.OnMainWindowClose;
        MainWindow.Show();
    }

    private static bool HasCurrentAccess()
    {
        try
        {
            var current = DockSession.Open();
            return string.Equals(current.Name, Session.Name, StringComparison.OrdinalIgnoreCase)
                && current.RoleSummary == Session.RoleSummary && current.EmployeeReference == Session.EmployeeReference;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or
                                   IOException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    private void CheckSessionAccess(object? sender, EventArgs e)
    {
        if (!HasCurrentAccess())
            EndDockSession("Dock access changed or could not be verified");
    }

    internal void SignOutOfDock()
    {
        EndDockSession("Signed out of Dock");
    }

    private void EndDockSession(string reason)
    {
        if (_sessionEndReason is not null || Dispatcher.HasShutdownStarted)
            return;

        _sessionEndReason = reason;
        Shutdown();
    }

    private void OnWindowsSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        string? reason = e.Reason switch
        {
            SessionSwitchReason.SessionLock => "Windows locked",
            SessionSwitchReason.SessionLogoff => "Windows signed out",
            SessionSwitchReason.ConsoleDisconnect or SessionSwitchReason.RemoteDisconnect => "Windows disconnected",
            _ => null
        };
        if (reason is not null)
            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Send,
                new Action(() => EndDockSession(reason)));
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _accessCheck.Stop();
        if (_watchingWindowsSession)
            SystemEvents.SessionSwitch -= OnWindowsSessionSwitch;
        Detector?.Dispose();
        if (_signInId is long signInId)
        {
            try
            {
                DockSignInHistory.RecordClosure(signInId, _sessionEndReason ?? "Dock closed");
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex)
            {
                System.Diagnostics.Trace.TraceWarning("Could not save Dock session closure. SQLite error {0}.",
                    ex.SqliteErrorCode);
            }
        }
        if (_databaseInitialized)
            DatabaseBootstrap.GetConnection().Dispose();
        base.OnExit(e);
    }
}
