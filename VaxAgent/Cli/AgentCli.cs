using System;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;

namespace VaxDrive.VaxAgent.Cli;

public class AgentCli
{
    public static Task<int> Main(string[] args)
    {
        return Task.FromResult(Run(args, VaxDrive.VaxAgent.Program.Run, arguments => VaxDrive.VaxAgent.Program.Run(arguments, useVax2: true),
            () => VaxDrive.VaxAgent.Program.Run([], useVax2: true, startScan: true)));
    }

    internal static int Run(string[] args, Func<string[], int> scan, Func<string[], int>? scanVax2 = null, Func<int>? startScan = null)
    {
        if (args.Length == 0)
        {
            PrintUsage();
            return 2;
        }

        try
        {
            switch (args[0].ToLowerInvariant())
            {
                case "--scan":
                    return scan(args.Skip(1).ToArray());

                case "--scan-vax2" when scanVax2 is not null:
                    return scanVax2(args.Skip(1).ToArray());

                case "--start-scan" when args.Length == 1 && startScan is not null:
                    return startScan();

                case "--version":
                    var version = Assembly.GetExecutingAssembly().GetName().Version;
                    Console.WriteLine($"VaxDrive Agent v{version}");
                    return 0;

                case "--help":
                case "-h":
                case "/?":
                    PrintUsage();
                    return 0;

                default:
                    PrintUsage();
                    return 2;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FATAL ERROR] {ex.Message}");
            return 1;
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("VaxDrive Agent CLI");
        Console.WriteLine("Usage: VaxAgent.exe --scan [drive-root]");
        Console.WriteLine("Commands:");
        Console.WriteLine("  --scan [root]  Run the local-only inventory scan and write a result");
        Console.WriteLine("  --scan-vax2 [root]  Encrypt inventory for the enrolled Dock");
        Console.WriteLine("  --start-scan   Start an authorized visit on the connected VAXDRIVE USB");
        Console.WriteLine("  --version      Show the agent version");
        Console.WriteLine("  --help         Show this help text");
        Console.WriteLine("Exit codes: 0 success, 1 scan failed, 2 invalid arguments, 3 scan saved but USB ejection unconfirmed.");
    }
}
