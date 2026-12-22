using System.IO;
using System.Security.Cryptography;
using VaxDrive.Shared.Usb;

using Xunit;

namespace VaxDrive.VaxAgent.Tests;

public sealed class FieldVisitExpiryTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("visit-expiry-");
    private string Checkpoint => Path.Combine(_directory.FullName, "clock.checkpoint");

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = new(2025, 1, 1, 12, 0, 0, TimeSpan.Zero);
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override DateTimeOffset GetUtcNow() => _now;
        public override long GetTimestamp() => _ticks;
        public void Advance(TimeSpan elapsed, TimeSpan wallElapsed)
        {
            _ticks += elapsed.Ticks;
            _now += wallElapsed;
        }
    }

    [Fact]
    public void DeadlineIsExclusiveAndMonotonicTimeCannotExtendVisit()
    {
        var time = new TestClock();
        using var clock = new VisitClock(Checkpoint, time);
        var expiry = time.GetUtcNow().AddSeconds(10);
        time.Advance(TimeSpan.FromSeconds(9), TimeSpan.FromSeconds(8));
        Assert.True(clock.ConfirmActive(expiry) < expiry);
        time.Advance(TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
        Assert.Contains("expired", Assert.Throws<InvalidDataException>(() => clock.ConfirmActive(expiry)).Message);
    }

    [Fact]
    public void RollbackIsRejectedDuringSessionAndAfterReopening()
    {
        var time = new TestClock();
        using (var clock = new VisitClock(Checkpoint, time))
        {
            time.Advance(TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));
            clock.Observe();
            time.Advance(TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(-3));
            Assert.Contains("backwards", Assert.Throws<InvalidDataException>(() => clock.Observe()).Message);
        }
        Assert.Contains("backwards", Assert.Throws<InvalidDataException>(() =>
            new VisitClock(Checkpoint, time)).Message);
    }

    [Fact]
    public void DamagedCheckpointBlocksRatherThanResettingTime()
    {
        File.WriteAllBytes(Checkpoint, [1, 2, 3]);
        Assert.Throws<InvalidDataException>(() => new VisitClock(Checkpoint, new TestClock()));
    }

    [Fact]
    public void SignedExpiryAndMinimumSequenceAreEnforcedAtVerification()
    {
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = new TestClock().GetUtcNow();
        var issue = new UsbIssue(2, Guid.NewGuid(), Guid.NewGuid(), 2, now, now.AddMinutes(1),
            "fixture", new UsbFile("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
            Guid.NewGuid(), SignedUsbRecords.KeyDigest(workstation));
        var signed = SignedUsbRecords.SignIssue(issue, issuer, now);
        Assert.Equal(issue, SignedUsbRecords.VerifyIssue(signed.Payload, signed.Signature, issuer,
            issue.MediaId, 2, issue.ExpiresAt.AddTicks(-1)));
        Assert.Contains("expired", Assert.Throws<InvalidDataException>(() => SignedUsbRecords.VerifyIssue(
            signed.Payload, signed.Signature, issuer, issue.MediaId, 2, issue.ExpiresAt)).Message);
        Assert.Throws<InvalidDataException>(() => SignedUsbRecords.VerifyIssue(
            signed.Payload, signed.Signature, issuer, issue.MediaId, 3, now));
    }

    public void Dispose() => _directory.Delete(recursive: true);
}
