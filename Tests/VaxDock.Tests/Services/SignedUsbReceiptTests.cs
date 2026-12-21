using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Usb;
using Xunit;

namespace VaxDock.Tests.Services;

public sealed class SignedUsbReceiptTests
{
    [Fact]
    public void VisitAccessIsBoundToSignedDeadlineAndVisit()
    {
        using var issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var worker = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid();
        string code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var issue = new UsbIssue(2, Guid.NewGuid(), id, 1, now, now.AddMinutes(1), "test",
            new UsbFile("definitions.enc", 1, Convert.ToHexString(SHA256.HashData([1]))),
            Guid.NewGuid(), SignedUsbRecords.KeyDigest(worker), SignedUsbRecords.AccessDigest(id, code));
        var signed = SignedUsbRecords.SignIssue(issue, issuer, now);
        var verified = SignedUsbRecords.VerifyIssue(signed.Payload, signed.Signature, issuer, issue.MediaId, 1, now);
        Assert.True(SignedUsbRecords.AcceptsCode(verified, code));
        Assert.False(SignedUsbRecords.AcceptsCode(verified, new string('0', 32)));
        Assert.False(SignedUsbRecords.AcceptsCode(verified with { VisitId = Guid.NewGuid() }, code));
        Assert.Throws<InvalidDataException>(() => SignedUsbRecords.VerifyIssue(signed.Payload, signed.Signature,
            issuer, issue.MediaId, 1, issue.ExpiresAt));
    }

    [Fact]
    public void ReceiptBindsResultToTrustedWorkstationAndVisitCheckpoint()
    {
        using RSA recipient = RSA.Create(3072);
        using ECDsa workstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa otherWorkstation = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa publicKey = ECDsa.Create(workstation.ExportParameters(false));
        var now = DateTimeOffset.UtcNow;
        string Digest(ReadOnlySpan<byte> value) => Convert.ToHexString(SHA256.HashData(value));
        var issue = new UsbIssue(1, Guid.NewGuid(), Guid.NewGuid(), 1, now, now.AddHours(1), "fixture",
            new UsbFile("definitions.enc", 1, Digest([1])));
        byte[] issuePayload = JsonSerializer.SerializeToUtf8Bytes(issue);
        string issueDigest = Digest(issuePayload);
        byte[] result = Vax2Envelope.Encrypt("fixture"u8, Guid.NewGuid(), recipient, 2, SHA256.HashData("build"u8));
        var workstationId = Guid.NewGuid();
        var scanId = Guid.NewGuid();
        var signed = SignedUsbRecords.SignReceipt(issue, issuePayload, workstationId, scanId, 1, null, result, workstation);

        UsbReceipt Verify(ECDsa key, string expectedIssue, Guid expectedWorkstation, long sequence, byte[] content) =>
            SignedUsbRecords.VerifyReceiptAndResult(signed.Payload, signed.Signature, key, issue,
                expectedIssue, expectedWorkstation, sequence, null, content);

        var receipt = Verify(publicKey, issueDigest, workstationId, 1, result);
        Assert.Equal(scanId, receipt.ScanId);
        Assert.Equal($"{scanId:N}.vax", receipt.Result.Name);
        Assert.Throws<InvalidDataException>(() => Verify(otherWorkstation, issueDigest, workstationId, 1, result));
        Assert.Throws<InvalidDataException>(() => Verify(publicKey, Digest("another issue"u8), workstationId, 1, result));
        Assert.Throws<InvalidDataException>(() => Verify(publicKey, issueDigest, Guid.NewGuid(), 1, result));
        Assert.Throws<InvalidDataException>(() => Verify(publicKey, issueDigest, workstationId, 2, result));
        result[^1] ^= 1;
        Assert.Throws<InvalidDataException>(() => Verify(publicKey, issueDigest, workstationId, 1, result));
    }
}
