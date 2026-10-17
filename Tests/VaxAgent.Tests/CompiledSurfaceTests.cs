using System;
using System.Linq;
using Xunit;
using VaxDrive.VaxAgent;

namespace VaxDrive.VaxAgent.Tests;

public class CompiledSurfaceTests
{
    private static readonly string[] DeferredNamespacePrefixes =
    {
        "VaxDrive.VaxAgent.Alerting",
        "VaxDrive.VaxAgent.Checks.Yara",
        "VaxDrive.VaxAgent.Network",
        "VaxDrive.VaxAgent.Reporting",
        "VaxDrive.VaxAgent.Services",
        "VaxDrive.VaxAgent.Startup"
    };

    [Fact]
    public void CollectorAssembly_DoesNotContainDeferredSurfaces()
    {
        Type[] compiledTypes = typeof(Program).Assembly.GetTypes();

        foreach (string prefix in DeferredNamespacePrefixes)
        {
            Assert.DoesNotContain(compiledTypes, type =>
                type.Namespace != null && type.Namespace.StartsWith(prefix, StringComparison.Ordinal));
        }

        Assert.DoesNotContain(compiledTypes, type => type.Name == "PlcBannerCheck");
        Assert.DoesNotContain(compiledTypes, type => type.Name == "OperatorConsole");
    }

    [Fact]
    public void CollectorAssembly_DoesNotReferenceRemovedNetworkPackages()
    {
        string[] referencedAssemblies = typeof(Program).Assembly
            .GetReferencedAssemblies()
            .Select(reference => reference.Name ?? string.Empty)
            .ToArray();

        Assert.DoesNotContain("SharpPcap", referencedAssemblies);
        Assert.DoesNotContain("Microsoft.Data.Sqlite", referencedAssemblies);
        Assert.DoesNotContain("System.Diagnostics.EventLog", referencedAssemblies);
        Assert.DoesNotContain("Microsoft.Win32.SystemEvents", referencedAssemblies);
    }
}
