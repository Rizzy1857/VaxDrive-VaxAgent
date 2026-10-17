using System;
using System.Threading;
using VaxDrive.Models;
using VaxDrive.VaxAgent.Checks;
using Xunit;

namespace VaxDrive.VaxAgent.Tests.Orchestration;

public sealed class ScanOrchestratorTests
{
    private sealed class LateMutationCheck : ICheck
    {
        public string Name => "LateMutationCheck";

        public CheckResult Run(ScanContext context, CancellationToken ct)
        {
            Thread.Sleep(400);
            context.Result.Findings.Add(new Finding { Component = "must-not-escape" });
            return CheckResult.Ok();
        }
    }

    private sealed class FastCheck : ICheck
    {
        public string Name => "FastCheck";

        public CheckResult Run(ScanContext context, CancellationToken ct)
        {
            context.Result.Findings.Add(new Finding { Component = "committed" });
            return CheckResult.Ok();
        }
    }

    private sealed class FailedMutationCheck : ICheck
    {
        public string Name => "FailedMutationCheck";

        public CheckResult Run(ScanContext context, CancellationToken ct)
        {
            context.Result.Findings.Add(new Finding { Component = "partial" });
            return CheckResult.Failed("fixture failure");
        }
    }

    [Fact]
    public void RunAll_TimedOutCheckCannotMutateSealedResult()
    {
        var context = new ScanContext();
        var orchestrator = new ScanOrchestrator(new ICheck[] { new LateMutationCheck(), new FastCheck() }, TimeSpan.FromMilliseconds(50));

        ScanResult result = orchestrator.RunAll(context);
        Thread.Sleep(450);

        Assert.DoesNotContain(result.Findings, f => f.Component == "must-not-escape");
        Assert.DoesNotContain(result.Findings, f => f.Component == "committed");
        Assert.Equal("timed_out", result.ModuleOutcomes[0].Status);
        Assert.Equal("not_run", result.ModuleOutcomes[1].Status);
        Assert.Equal("0%", result.ScanCompleteness);
    }

    [Fact]
    public void RunAll_FailedCheckDiscardsPartialStateAndContinues()
    {
        var context = new ScanContext();
        var orchestrator = new ScanOrchestrator(new ICheck[] { new FailedMutationCheck(), new FastCheck() }, TimeSpan.FromSeconds(2));

        ScanResult result = orchestrator.RunAll(context);

        Assert.DoesNotContain(result.Findings, f => f.Component == "partial");
        Assert.Contains(result.Findings, f => f.Component == "committed");
        Assert.Equal("failed", result.ModuleOutcomes[0].Status);
        Assert.Equal("succeeded", result.ModuleOutcomes[1].Status);
        Assert.Equal("50%", result.ScanCompleteness);
    }
}
