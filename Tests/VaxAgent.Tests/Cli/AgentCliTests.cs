using System.Threading.Tasks;
using Xunit;
using VaxDrive.VaxAgent.Cli;

namespace VaxDrive.VaxAgent.Tests.Cli;

public class AgentCliTests
{
    [Theory]
    [InlineData(new string[] { }, 2)]
    [InlineData(new string[] { "--unknown" }, 2)]
    public async Task Main_InvalidArgs_ReturnsExitCode2(string[] args, int expectedExitCode)
    {
        // Act
        int result = await AgentCli.Main(args);

        // Assert
        Assert.Equal(expectedExitCode, result);
    }

    [Fact]
    public async Task Main_VersionArg_ReturnsExitCode0()
    {
        // Act
        int result = await AgentCli.Main(new string[] { "--version" });

        // Assert
        Assert.Equal(0, result);
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("-h")]
    [InlineData("/?")]
    public async Task Main_HelpArg_ReturnsExitCode0(string argument)
    {
        int result = await AgentCli.Main(new[] { argument });

        Assert.Equal(0, result);
    }

    [Fact]
    public void Run_Scan_ForwardsRootAndExitCode()
    {
        string[]? forwarded = null;

        int result = AgentCli.Run(new[] { "--scan", "X:\\VAXDRIVE" }, args =>
        {
            forwarded = args;
            return 7;
        });

        Assert.Equal(7, result);
        Assert.Equal(new[] { "X:\\VAXDRIVE" }, forwarded);
    }

    [Fact]
    public void Run_ScanVax2_ForwardsRootWithoutInvokingLegacyScan()
    {
        int result = AgentCli.Run(new[] { "--scan-vax2", @"X:\VAXDRIVE" }, _ => 99, arguments =>
        {
            Assert.Equal(new[] { @"X:\VAXDRIVE" }, arguments);
            return 7;
        });

        Assert.Equal(7, result);
    }

    [Fact]
    public void Run_Version_DoesNotInvokeScan()
    {
        bool invoked = false;

        int result = AgentCli.Run(new[] { "--version" }, _ =>
        {
            invoked = true;
            return 0;
        });

        Assert.Equal(0, result);
        Assert.False(invoked);
    }
}
