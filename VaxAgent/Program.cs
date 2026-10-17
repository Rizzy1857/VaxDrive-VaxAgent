using System;
using System.IO;
using System.Reflection;
using VaxDrive.Models;
using VaxDrive.VaxAgent.Checks;
using VaxDrive.VaxAgent.Crypto;
using VaxDrive.VaxAgent.Definitions;
using VaxDrive.VaxAgent.Output;

namespace VaxDrive.VaxAgent;

public static class Program
{
    public static int Run(string[] args)
    {
        VaxDrive.VaxAgent.Diagnostics.CrashLogger.Initialize();
        try
        {
            Console.WriteLine("[*] Starting VaxAgent...");

            // 1. Resolve paths
            string drivePath = GetDrivePath(args);
            string defsPath = Path.Combine(drivePath, "definitions", "definitions.json");
            string resultsPath = Path.Combine(drivePath, "results");

            if (!Directory.Exists(resultsPath))
            {
                Directory.CreateDirectory(resultsPath);
            }

            // 2. Load Definitions
            var loader = new DefinitionLoader();
            DefinitionPack? pack = loader.Load(defsPath);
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
            var orchestrator = new ScanOrchestrator(checks);
            ScanResult result = orchestrator.RunAll(context);

            // 6. Crypto & Output
            byte[] hardwareToken = HardwareTokenProvider.GetTokenBytes(drivePath);
            byte[] aesKey = KeyDerivation.DeriveAesKey(hardwareToken);
            byte[] hmacKey = KeyDerivation.DeriveHmacKey(hardwareToken);

            var writer = new VaxFileWriter();
            writer.Write(result, resultsPath, aesKey, hmacKey);

            Console.WriteLine("[+] Scan complete. Legacy VAX1 payload encrypted and authenticated.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[!] CRITICAL FAILURE: {ex.Message}");
            return 1;
        }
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
