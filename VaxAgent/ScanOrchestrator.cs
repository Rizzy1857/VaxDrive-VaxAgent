using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using VaxDrive.Models;
using VaxDrive.VaxAgent.Checks;

namespace VaxDrive.VaxAgent;

public sealed class ScanOrchestrator
{
    private readonly IReadOnlyList<ICheck> _checks;
    private readonly TimeSpan _overallDeadline;

    public ScanOrchestrator(IEnumerable<ICheck> checks, TimeSpan? overallDeadline = null)
    {
        _checks = checks.ToArray();
        _overallDeadline = overallDeadline ?? TimeSpan.FromSeconds(90);
        if (_overallDeadline <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(overallDeadline));
    }

    public ScanResult RunAll(ScanContext context, CancellationToken cancellationToken = default,
        Action? confirmAuthorization = null)
    {
        var overall = Stopwatch.StartNew();

        foreach (ICheck check in _checks)
        {
            cancellationToken.ThrowIfCancellationRequested();
            confirmAuthorization?.Invoke();
            TimeSpan remaining = _overallDeadline - overall.Elapsed;
            if (remaining <= TimeSpan.Zero)
            {
                RecordOutcome(context, check.Name, "not_run", 0, "Overall collection deadline was exhausted.");
                continue;
            }

            ScanContext isolated = context.CreateIsolatedSnapshot();
            var module = Stopwatch.StartNew();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            CheckResult? checkResult = null;
            Exception? unhandled = null;

            var worker = new Thread(() =>
            {
                try { checkResult = check.Run(isolated, cts.Token); }
                catch (Exception ex) { unhandled = ex; }
            })
            {
                IsBackground = true,
                Name = "VaxAgent-" + check.Name
            };
            worker.Start();

            bool finished = false;
            while (remaining > TimeSpan.Zero && !cancellationToken.IsCancellationRequested)
            {
                TimeSpan wait = remaining < TimeSpan.FromMilliseconds(100) ? remaining : TimeSpan.FromMilliseconds(100);
                if (worker.Join(wait))
                {
                    finished = true;
                    break;
                }
                remaining = _overallDeadline - overall.Elapsed;
            }
            if (cancellationToken.IsCancellationRequested)
            {
                cts.Cancel();
                worker.Join(TimeSpan.FromMilliseconds(250));
                cancellationToken.ThrowIfCancellationRequested();
            }
            if (!finished)
            {
                cts.Cancel();
                worker.Join(TimeSpan.FromMilliseconds(250));
                RecordOutcome(context, check.Name, "timed_out", module.ElapsedMilliseconds,
                    $"Overall collection deadline of {_overallDeadline.TotalSeconds:0.###} seconds was exceeded.");
                continue;
            }

            if (unhandled != null)
            {
                RecordOutcome(context, check.Name, "failed", module.ElapsedMilliseconds,
                    "Unhandled exception: " + unhandled.Message);
                continue;
            }

            if (checkResult == null || !checkResult.Success)
            {
                RecordOutcome(context, check.Name, "failed", module.ElapsedMilliseconds,
                    checkResult?.Error ?? "Check returned no result.");
                continue;
            }

            context.Commit(isolated);
            RecordOutcome(context, check.Name, "succeeded", module.ElapsedMilliseconds, null);
        }

        cancellationToken.ThrowIfCancellationRequested();
        confirmAuthorization?.Invoke();
        int succeeded = context.Result.ModuleOutcomes.Count(x => x.Status == "succeeded");
        context.Result.ScanCompleteness = _checks.Count == 0
            ? "0%"
            : $"{Math.Round((double)succeeded / _checks.Count * 100)}%";
        return context.Result;
    }

    private static void RecordOutcome(ScanContext context, string module, string status, long durationMs, string? error)
    {
        context.Result.ModuleOutcomes.Add(new ModuleOutcome
        {
            Module = module,
            Status = status,
            DurationMilliseconds = durationMs,
            Error = error
        });

        if (error != null) context.Result.CheckErrors[module] = error;
    }
}
