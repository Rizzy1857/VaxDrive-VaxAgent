using System.IO;
using System.Security.Cryptography;
using VaxDrive.Shared.Usb;
using Xunit;

namespace VaxDrive.VaxAgent.Tests;

public sealed class FieldVisitCodeTests
{
    [Fact]
    public void GeneratedCodeAcceptsGroupedEntryAndRejectsWrongVisit()
    {
        string code = SignedUsbRecords.NewAccessCode();
        Assert.Matches("^[A-HJ-NP-Z2-9]{16}$", code);
        var now = DateTimeOffset.UtcNow;
        var issue = new UsbIssue(2, Guid.NewGuid(), Guid.NewGuid(), 1, now, now.AddHours(1),
            "fixture", new UsbFile("definitions.enc", 1, new string('A', 64)),
            Guid.NewGuid(), new string('B', 64));
        issue = issue with { AccessDigest = SignedUsbRecords.AccessDigest(issue.VisitId, code) };
        string formatted = $"{code[..4]}-{code[4..8]} {code[8..12]}-{code[12..]}".ToLowerInvariant();

        Assert.True(SignedUsbRecords.AcceptsCode(issue, formatted));
        Assert.True(SignedUsbRecords.AcceptsCode(issue, code));
        Assert.False(SignedUsbRecords.AcceptsCode(issue, code + "0"));
        Assert.False(SignedUsbRecords.AcceptsCode(issue, code + new string(' ', 64)));
        Assert.False(SignedUsbRecords.AcceptsCode(issue with { VisitId = Guid.NewGuid() }, formatted));
    }

    [Fact]
    public void RetryCountPersistsAndEmployeeMappingIsExplicit()
    {
        var directory = Directory.CreateTempSubdirectory("field-code-");
        try
        {
            string checkpoint = Path.Combine(directory.FullName, "attempts");
            var now = DateTimeOffset.UtcNow;
            string employee = SignedUsbRecords.EmployeeReference("synthetic-one");
            var issue = new UsbIssue(2, Guid.NewGuid(), Guid.NewGuid(), 1, now, now.AddHours(1),
                "fixture", new UsbFile("definitions.enc", 1, new string('A', 64)),
                Guid.NewGuid(), new string('B', 64), EmployeeReference: employee);
            string code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            issue = issue with { AccessDigest = SignedUsbRecords.AccessDigest(issue.VisitId, code) };
            Assert.True(SignedUsbRecords.EmployeeMatches(employee, "synthetic-one", null));
            Assert.False(SignedUsbRecords.EmployeeMatches(employee, "synthetic-two", null));
            Assert.True(SignedUsbRecords.EmployeeMatches(employee, "synthetic-two", "synthetic-two"));
            using (var attempts = new VisitCodeAttempts(checkpoint))
            {
                Assert.Throws<InvalidDataException>(() => attempts.TryCode(issue, code, () => throw new InvalidDataException("expired")));
                Assert.False(attempts.TryCode(issue, "wrong", () => { }));
                Assert.True(attempts.TryCode(issue, code, () => { }));
            }
            using var reopened = new VisitCodeAttempts(checkpoint);
            Assert.Equal(2, reopened.Remaining);
            Assert.False(reopened.TryCode(issue, "wrong", () => { }));
            Assert.False(reopened.TryCode(issue, "wrong", () => { }));
            Assert.Throws<InvalidDataException>(() => reopened.TryCode(issue, code, () => { }));
        }
        finally { directory.Delete(recursive: true); }
    }
}
