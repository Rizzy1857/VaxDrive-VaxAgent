using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace VaxDrive.Shared.Usb;

internal sealed record UsbIssue(int Version, Guid MediaId, Guid VisitId, long Sequence,
    DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, string DatabaseVersion, UsbFile Database);

internal sealed record UsbReceipt(int Version, Guid WorkstationId, Guid VisitId, Guid ScanId,
    string IssueDigest, long Sequence, string? PreviousReceiptDigest, UsbFile Result);

internal sealed record UsbFile(string Name, long Length, string Sha256)
{
    public bool Matches(Stream stagedFile)
    {
        if (!stagedFile.CanSeek || stagedFile.Length != Length)
            return false;

        stagedFile.Position = 0;
        byte[] digest = SHA256.HashData(stagedFile);
        stagedFile.Position = 0;
        return CryptographicOperations.FixedTimeEquals(digest, Convert.FromHexString(Sha256));
    }
}

internal static class SignedUsbRecords
{
    private const int MaximumRecordBytes = 16 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

    public static UsbIssue VerifyIssue(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature,
        ECDsa trustedDockKey, Guid expectedMediaId, long minimumSequence, DateTimeOffset now)
    {
        var issue = Verify<UsbIssue>(payload, signature, trustedDockKey);
        if (issue.Version != 1 || expectedMediaId == Guid.Empty || issue.MediaId != expectedMediaId ||
            issue.VisitId == Guid.Empty || issue.Sequence <= 0 || issue.Sequence < minimumSequence ||
            issue.IssuedAt > now || issue.ExpiresAt <= now ||
            string.IsNullOrWhiteSpace(issue.DatabaseVersion) || issue.DatabaseVersion.Length > 128)
            throw new InvalidDataException("The USB issue does not match the current authorization.");

        ValidateFile(issue.Database, "definitions.enc");
        return issue;
    }

    public static UsbReceipt VerifyReceipt(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature,
        ECDsa trustedWorkstationKey, UsbIssue issue, string expectedIssueDigest,
        Guid expectedWorkstationId, long expectedSequence, string? expectedPreviousReceiptDigest)
    {
        var receipt = Verify<UsbReceipt>(payload, signature, trustedWorkstationKey);
        if (receipt.Version != 1 || expectedWorkstationId == Guid.Empty ||
            receipt.WorkstationId != expectedWorkstationId || receipt.VisitId != issue.VisitId ||
            receipt.ScanId == Guid.Empty || !IsDigest(receipt.IssueDigest) ||
            !string.Equals(receipt.IssueDigest, expectedIssueDigest, StringComparison.OrdinalIgnoreCase) ||
            receipt.Sequence <= 0 || receipt.Sequence != expectedSequence ||
            (receipt.Sequence == 1 ? receipt.PreviousReceiptDigest is not null : !IsDigest(receipt.PreviousReceiptDigest)) ||
            !string.Equals(receipt.PreviousReceiptDigest, expectedPreviousReceiptDigest, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The USB receipt does not match the current visit checkpoint.");

        ValidateFile(receipt.Result, $"{receipt.ScanId:N}.vax");
        return receipt;
    }

    private static T Verify<T>(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature, ECDsa trustedKey)
    {
        if (payload.IsEmpty || payload.Length > MaximumRecordBytes || signature.Length != 64 ||
            trustedKey.KeySize != 256 || !trustedKey.VerifyData(payload, signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("The USB record signature is invalid.");

        try
        {
            return JsonSerializer.Deserialize<T>(payload, JsonOptions)
                ?? throw new InvalidDataException("The USB record is empty.");
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("The USB record is malformed.", exception);
        }
    }

    private static void ValidateFile(UsbFile? file, string expectedName)
    {
        if (file is null || file.Name != expectedName || file.Length <= 0 || !IsDigest(file.Sha256))
            throw new InvalidDataException("The USB file inventory is invalid.");
    }

    private static bool IsDigest(string? value)
    {
        if (value?.Length != 64)
            return false;

        foreach (char character in value)
        {
            if (!char.IsAsciiHexDigit(character))
                return false;
        }

        return true;
    }
}

