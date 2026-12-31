using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Usb;
using VaxDrive.Models;
using VaxDrive.VaxAgent.Checks;
using VaxDrive.VaxAgent.Crypto;
using VaxDrive.VaxAgent.Definitions;
using VaxDrive.VaxAgent.Output;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxAgent;

public static class Program
{
    public static int Run(string[] args) => Run(args, useVax2: false);

    internal static int Run(string[] args, bool useVax2, bool startScan = false)
    {
        VaxDrive.VaxAgent.Diagnostics.CrashLogger.Initialize();
        bool interactive = startScan && ScanCompletion.Interactive;
        var stage = ScanStage.Visit;
        (ScanResult Result, string Root, string Volume)? saved;
        try
        {
            saved = Collect(args, useVax2, startScan, ref stage);
        }
        catch (Exception ex)
        {
            if (interactive) Console.WriteLine();
            Console.Error.WriteLine($"[!] Scan stopped. {ex.Message}");
            if (interactive) ScanCompletion.Failure(ex, stage).Show();
            return 1;
        }

        // Collect has closed all visit, result and signing handles. A retry
        // must never collect again, reserve a second visit or rewrite evidence.
        if (saved is not { } field) return 0;
        var eject = new UsbEjection(field.Root, field.Volume);
        return ScanCompletion.Finish(field.Result, () => UsbRemovalLog.Record(UsbOperation.Scan, eject.Request()),
            interactive ? screen => screen.Show() : null);
    }

    private static (ScanResult Result, string Root, string Volume)? Collect(
        string[] args, bool useVax2, bool startScan, ref ScanStage stage)
    {
        Console.WriteLine("[*] Starting VaxAgent...");

        // 1. Resolve paths
        string drivePath;
        if (startScan)
        {
            var candidates = DockMedia.FindAll().Take(2).ToArray();
            if (candidates.Length != 1)
                throw new IOException(ScanCompletion.MediaRequired);
            drivePath = candidates[0].Root;
        }
        else
        {
            drivePath = GetDrivePath(args);
        }
        using var visit = FieldVisit.Open(drivePath);
        if (startScan && visit is null)
            throw new InvalidDataException("Start Scan requires an enrolled workstation and an issued visit.");
        if (visit is not null)
        {
            stage = ScanStage.Screening;
            Console.WriteLine("[*] Checking the USB for malware. Keep the drive connected...");
            visit.Screen();
            stage = ScanStage.Definitions;
            Console.WriteLine("[*] Checking the signed definitions and workstation setup...");
        }
        using var recipient = useVax2 || visit is not null ? WindowsVax2Recipients.OpenEncryptionKey() : null;
        string defsPath = Path.Combine(visit?.VolumePath ?? drivePath, "definitions", "definitions.json");
        string resultsPath = Path.Combine(visit?.VolumePath ?? drivePath, "results");

        if (!Directory.Exists(resultsPath))
        {
            Directory.CreateDirectory(resultsPath);
        }

        // 2. Load Definitions
        var loader = new DefinitionLoader();
        DefinitionPack? pack = visit is null ? loader.Load(defsPath) : visit.LoadDefinitions();
        visit?.CheckStart(pack);
        if (pack == null)
        {
            Console.WriteLine("[!] Definitions are unavailable. Inventory will continue, but vulnerability assessment will be marked incomplete.");
        }

        // 3. Initialize Context
        var context = new ScanContext
        {
            DefinitionsPath = defsPath,
            ResultsPath = resultsPath
        };
        context.Result.CollectorVersion = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "unknown";

        if (pack != null)
        {
            context.Result.DefinitionsPackVersion = pack.PackVersion;
            context.Result.DefinitionsPackGenerated = pack.Generated;
        }

        // 4. Assemble Checks
        var checks = new ICheck[]
        {
            new FirmwareCheck(),
            new OsCheck(),
            new InstalledSoftwareCheck(),
            new ServicesCheck(),
            new ScheduledTasksCheck(),
            new OpenPortsCheck(),
            new UsbHistoryCheck(),
            new RogueProcessCheck(pack),
            new CveMatchCheck(pack)
        };

        // 5. Run Orchestrator
        stage = ScanStage.Collection;
        if (visit is not null) Console.WriteLine($"[*] Running {checks.Length} workstation checks...");
        var orchestrator = new ScanOrchestrator(checks);
        ScanResult result = orchestrator.RunAll(context, visit?.Token ?? default,
            visit is null ? null : visit.ConfirmActive);

        // 6. Crypto & Output
        stage = ScanStage.Publication;
        if (visit is not null) Console.WriteLine("[*] Saving and verifying the encrypted result and signed receipt...");
        var writer = new VaxFileWriter();
        if (recipient is not null)
        {
            string buildPath = Assembly.GetExecutingAssembly().Location;
            if (string.IsNullOrEmpty(buildPath))
                buildPath = Environment.ProcessPath ?? throw new IOException("Collector image path is unavailable.");

            using var build = File.OpenRead(buildPath);
            if (visit is null)
                writer.WriteVax2(result, resultsPath, recipient, SHA256.HashData(build));
            else
                visit.Save(result, recipient, SHA256.HashData(build));
            if (visit is null)
                Console.WriteLine("[+] Scan complete. VAX2 evidence encrypted for the enrolled Dock.");
        }
        else
        {
            byte[] hardwareToken = HardwareTokenProvider.GetTokenBytes(drivePath);
            try
            {
                byte[] aesKey = KeyDerivation.DeriveAesKey(hardwareToken);
                byte[] hmacKey = KeyDerivation.DeriveHmacKey(hardwareToken);
                try { writer.Write(result, resultsPath, aesKey, hmacKey); }
                finally
                {
                    CryptographicOperations.ZeroMemory(aesKey);
                    CryptographicOperations.ZeroMemory(hmacKey);
                }
            }
            finally { CryptographicOperations.ZeroMemory(hardwareToken); }

            Console.WriteLine("[+] Scan complete. Legacy VAX1 payload encrypted and authenticated.");
        }
        return visit is null ? null : (result, drivePath, visit.VolumePath);
    }

    internal static string GetDrivePath(string[] args)
    {
        if (args.Length > 1)
        {
            throw new ArgumentException("The scan accepts at most one drive-root argument.");
        }

        if (args.Length == 1)
        {
            string requestedPath = Path.GetFullPath(args[0]);
            if (!Directory.Exists(requestedPath))
            {
                throw new DirectoryNotFoundException($"Drive root does not exist: {requestedPath}");
            }

            RejectSystemDirectory(requestedPath);
            return NormalizeDirectoryPath(requestedPath);
        }

        string path = null;
        string source = null;

        try
        {
            string modulePath = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
            if (!string.IsNullOrEmpty(modulePath))
            {
                path = Path.GetDirectoryName(modulePath);
                source = "Process.MainModule";
            }
        }
        catch { }

        if (string.IsNullOrEmpty(path) || path.IndexOf("System32", StringComparison.OrdinalIgnoreCase) >= 0)
        {
            try
            {
                string asmPath = System.Reflection.Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(asmPath))
                {
                    path = Path.GetDirectoryName(asmPath);
                    source = "Assembly.Location";
                }
            }
            catch { }
        }

        if (string.IsNullOrEmpty(path) || path.IndexOf("System32", StringComparison.OrdinalIgnoreCase) >= 0)
        {
            path = AppDomain.CurrentDomain.BaseDirectory;
            source = "AppDomain.BaseDirectory";
            
            if (!string.IsNullOrEmpty(path) && (path.EndsWith("\\") || path.EndsWith("/")))
            {
                path = path.Substring(0, path.Length - 1);
            }
        }

        if (path != null) RejectSystemDirectory(path);

        Console.WriteLine($"[HMAC_AUDIT] {DateTime.UtcNow:O} | Program | Drive path resolved via {source}");
        return path ?? AppDomain.CurrentDomain.BaseDirectory;
    }

    private static void RejectSystemDirectory(string path)
    {
        string normalized = NormalizeDirectoryPath(path);
        string systemDirectory = NormalizeDirectoryPath(Environment.SystemDirectory);

        if (normalized.Equals(systemDirectory, StringComparison.OrdinalIgnoreCase) ||
            normalized.StartsWith(systemDirectory + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Fatal: drive root resolved inside the Windows system directory.");
        }
    }

    private static string NormalizeDirectoryPath(string path)
    {
        string fullPath = Path.GetFullPath(path);
        string? root = Path.GetPathRoot(fullPath);
        if (!string.IsNullOrEmpty(root) && fullPath.Equals(root, StringComparison.OrdinalIgnoreCase))
        {
            return root;
        }

        return fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }
}
