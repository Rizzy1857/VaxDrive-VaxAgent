using System;
using System.IO;
using System.Windows;
using VaxDrive.VaxDock.Data;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxDock;

public partial class App : Application
{
    private bool _databaseInitialized;
    internal static DockSession Session { get; private set; } = DockSession.Engineering;
    public static ScanRepository ScanRepo { get; private set; } = null!;
    public static DeviceRepository DeviceRepo { get; private set; } = null!;
    public static FindingRepository FindingRepo { get; private set; } = null!;
    public static QuarantineService Quarantine { get; private set; } = null!;
    public static IngestPipeline Pipeline { get; private set; } = null!;
    internal static bool UsbPilotEnabled { get; } = Environment.GetEnvironmentVariable("VAXDOCK_USB_PILOT") == "1";
    internal static UsbRegistry? UsbRegistrations { get; private set; }
    internal static UsbVisitStore? UsbVisits { get; private set; }
    internal static UsbMalwareGate UsbGate { get; } = new();
    public static DriveDetector Detector { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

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

        string dbPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "VaxDrive.db");
        DatabaseBootstrap.Initialize(dbPath);
        _databaseInitialized = true;
        if (UsbPilotEnabled)
        {
            UsbRegistrations = new UsbRegistry(dbPath);
            UsbVisits = new UsbVisitStore(dbPath);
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
        MainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Detector?.Dispose();
        if (_databaseInitialized)
            DatabaseBootstrap.GetConnection().Dispose();
        base.OnExit(e);
    }
}
