using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace VaxDrive.Shared.Usb;

internal sealed record UsbIssue(int Version, Guid MediaId, Guid VisitId, long Sequence,
    DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, string DatabaseVersion, UsbFile Database,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? WorkstationId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? WorkstationKeyDigest = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? AccessDigest = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? RegistrationDigest = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? EmployeeReference = null);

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

internal sealed record SignedUsbRecord(byte[] Payload, byte[] Signature);

internal sealed record UsbRegistrationCertificate(int Version, Guid MediaId, string VolumePath,
    DateTimeOffset ValidFrom, DateTimeOffset ExpiresAt);

internal static class SignedUsbRecords
{
    private const int MaximumRecordBytes = 16 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

    internal static byte[] SignRegistration(UsbRegistrationCertificate registration, ECDsa authority)
    {
        if (authority.KeySize != 256 || registration.Version != 1 || registration.MediaId == Guid.Empty ||
            string.IsNullOrWhiteSpace(registration.VolumePath) || registration.VolumePath.Length > 128 ||
            registration.ValidFrom == default || registration.ValidFrom >= registration.ExpiresAt)
            throw new InvalidDataException("Invalid registration identity, signing key or validity period.");

        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(registration, JsonOptions);
        byte[] signature = authority.SignData(payload, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return JsonSerializer.SerializeToUtf8Bytes(new SignedUsbRecord(payload, signature), JsonOptions);
    }

    internal const int MaximumRegistrationBytes = 4096;

    internal static UsbRegistrationCertificate VerifyRegistration(ReadOnlySpan<byte> bytes, ECDsa authority, Guid mediaId,
        string volume, DateTimeOffset now, DateTimeOffset issueExpiry)
    {
        if (bytes.IsEmpty || bytes.Length > MaximumRegistrationBytes)
            throw new InvalidDataException("Invalid registration certificate size.");
        SignedUsbRecord record;
        try
        {
            record = JsonSerializer.Deserialize<SignedUsbRecord>(bytes, JsonOptions)
                ?? throw new InvalidDataException("Missing registration certificate.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Malformed registration certificate.", ex);
        }
        var registration = Verify<UsbRegistrationCertificate>(record.Payload, record.Signature, authority);
        if (registration.Version != 1 || mediaId == Guid.Empty || registration.MediaId != mediaId ||
            string.IsNullOrWhiteSpace(volume) || volume.Length > 128 ||
            !string.Equals(volume, registration.VolumePath, StringComparison.OrdinalIgnoreCase) ||
            registration.ValidFrom == default || now < registration.ValidFrom ||
            now >= registration.ExpiresAt || issueExpiry > registration.ExpiresAt)
            throw new InvalidDataException("The registration does not cover this volume and visit.");
        return registration;
    }

    internal static string EmployeeReference(string sid) =>
        Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("VaxDrive employee v1\0" + sid.ToUpperInvariant())));

    internal static bool EmployeeMatches(string reference, string currentSid, string? mappedSid) =>
        string.Equals(reference, EmployeeReference(currentSid), StringComparison.Ordinal) ||
        string.Equals(mappedSid, currentSid, StringComparison.Ordinal);

    internal static string AccessDigest(Guid visit, string code) =>
        Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"{visit:N}/{code}")));

    private const string VisitCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    internal const int MaximumCodeInputLength = 64;

    internal static string NewAccessCode() => RandomNumberGenerator.GetString(VisitCodeAlphabet, 16);

    internal static bool AcceptsCode(UsbIssue issue, ReadOnlySpan<char> code)
    {
        if (issue.AccessDigest is not { Length: 64 } digest || !digest.All(char.IsAsciiHexDigit) ||
            code.Length > MaximumCodeInputLength)
            return false;

        Span<char> normalized = stackalloc char[32];
        int length = 0;
        foreach (char character in code)
        {
            if (character is ' ' or '-') continue;
            if (length == normalized.Length || !char.IsAsciiLetterOrDigit(character)) return false;
            normalized[length++] = char.ToUpperInvariant(character);
        }

        string canonical = new(normalized[..length]);
        if (length == 16 ? !canonical.All(VisitCodeAlphabet.Contains) :
            length != 32 || !canonical.All(char.IsAsciiHexDigit))
            return false;

        return CryptographicOperations.FixedTimeEquals(Convert.FromHexString(digest),
            Convert.FromHexString(AccessDigest(issue.VisitId, canonical)));
    }

    internal static string KeyDigest(ECDsa key) =>
        Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));

    internal static SignedUsbRecord SignIssue(UsbIssue issue, ECDsa issuer, DateTimeOffset now)
    {
        if (issue.Version != 2 || issuer.KeySize != 256)
            throw new InvalidDataException("New issues require version 2 and a P-256 issuer.");
        ValidateIssue(issue, issue.MediaId, 1, now);
        if (string.Equals(issue.WorkstationKeyDigest, KeyDigest(issuer), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Issue signing and workstation signing require separate keys.");
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(issue, JsonOptions);
        return new(payload, issuer.SignData(payload, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    public static UsbIssue VerifyIssue(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature,
        ECDsa trustedDockKey, Guid expectedMediaId, long minimumSequence, DateTimeOffset now)
    {
        var issue = Verify<UsbIssue>(payload, signature, trustedDockKey);
        ValidateIssue(issue, expectedMediaId, minimumSequence, now);
        if (issue.Version == 2 && string.Equals(issue.WorkstationKeyDigest, KeyDigest(trustedDockKey), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Issue signing and workstation signing require separate keys.");
        return issue;
    }

    private static void ValidateIssue(UsbIssue issue, Guid expectedMediaId, long minimumSequence, DateTimeOffset now)
    {
        bool validAssignment = issue.Version switch
        {
            1 => issue.WorkstationId is null && issue.WorkstationKeyDigest is null && issue.EmployeeReference is null,
            2 => issue.WorkstationId.GetValueOrDefault() != Guid.Empty && IsDigest(issue.WorkstationKeyDigest) &&
                (issue.EmployeeReference is null || IsDigest(issue.EmployeeReference)),
            _ => false
        };
        if (!validAssignment || expectedMediaId == Guid.Empty || issue.MediaId != expectedMediaId ||
            issue.VisitId == Guid.Empty || issue.Sequence <= 0 || issue.Sequence < minimumSequence ||
            issue.ExpiresAt <= issue.IssuedAt ||
            string.IsNullOrWhiteSpace(issue.DatabaseVersion) || issue.DatabaseVersion.Length > 128)
            throw new InvalidDataException("The USB issue does not match the current authorization.");

        if (issue.IssuedAt > now) throw new InvalidDataException("The signed USB visit starts in the future.");
        if (issue.ExpiresAt <= now) throw new InvalidDataException("Signed USB visit expired. Return to Dock for reconciliation and reissue.");
        ValidateFile(issue.Database, "definitions.enc");
    }

    // Callers supply the issue and checkpoint from the trusted visit workflow.
    internal static SignedUsbRecord SignReceipt(UsbIssue issue, ReadOnlySpan<byte> confirmedIssuePayload,
        Guid workstationId, Guid scanId, long sequence, string? previousReceiptDigest,
        ReadOnlySpan<byte> encryptedResult, ECDsa workstationKey)
    {
        if (!VaxDrive.Shared.Evidence.Vax2Envelope.HasMagic(encryptedResult))
            throw new InvalidDataException("A workstation receipt requires VAX2 evidence.");

        string issueDigest = Convert.ToHexString(SHA256.HashData(confirmedIssuePayload));
        var receipt = new UsbReceipt(1, workstationId, issue.VisitId, scanId, issueDigest,
            sequence, previousReceiptDigest, new UsbFile($"{scanId:N}.vax", encryptedResult.Length,
                Convert.ToHexString(SHA256.HashData(encryptedResult))));
        ValidateReceipt(receipt, issue, issueDigest, workstationId, sequence, previousReceiptDigest);

        if (issue.Version == 2 && !string.Equals(issue.WorkstationKeyDigest, KeyDigest(workstationKey), StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("The signing key differs from the signed assignment.");
        if (workstationKey.KeySize != 256)
            throw new CryptographicException("USB receipt signing requires a P-256 key.");

        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(receipt, JsonOptions);
        byte[] signature = workstationKey.SignData(payload, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return new SignedUsbRecord(payload, signature);
    }

    internal static UsbReceipt VerifyReceiptAndResult(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature,
        ECDsa trustedWorkstationKey, UsbIssue issue, string expectedIssueDigest, Guid expectedWorkstationId,
        long expectedSequence, string? expectedPreviousReceiptDigest, ReadOnlySpan<byte> encryptedResult)
    {
        UsbReceipt receipt = VerifyReceipt(payload, signature, trustedWorkstationKey, issue,
            expectedIssueDigest, expectedWorkstationId, expectedSequence, expectedPreviousReceiptDigest);
        if (!VaxDrive.Shared.Evidence.Vax2Envelope.HasMagic(encryptedResult) ||
            encryptedResult.Length != receipt.Result.Length ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(encryptedResult),
                Convert.FromHexString(receipt.Result.Sha256)))
            throw new InvalidDataException("The encrypted result does not match its signed receipt.");

        return receipt;
    }

    public static UsbReceipt VerifyReceipt(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature,
        ECDsa trustedWorkstationKey, UsbIssue issue, string expectedIssueDigest,
        Guid expectedWorkstationId, long expectedSequence, string? expectedPreviousReceiptDigest)
    {
        if (issue.Version == 2 && !string.Equals(issue.WorkstationKeyDigest, KeyDigest(trustedWorkstationKey), StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException("The verification key differs from the signed assignment.");
        var receipt = Verify<UsbReceipt>(payload, signature, trustedWorkstationKey);
        ValidateReceipt(receipt, issue, expectedIssueDigest, expectedWorkstationId, expectedSequence, expectedPreviousReceiptDigest);
        return receipt;
    }

    private static void ValidateReceipt(UsbReceipt receipt, UsbIssue issue, string expectedIssueDigest,
        Guid expectedWorkstationId, long expectedSequence, string? expectedPreviousReceiptDigest)
    {
        if (issue.Version == 2 && issue.WorkstationId != expectedWorkstationId)
            throw new InvalidDataException("The workstation differs from the signed assignment.");
        if (receipt.Version != 1 || expectedWorkstationId == Guid.Empty ||
            receipt.WorkstationId != expectedWorkstationId || receipt.VisitId != issue.VisitId ||
            receipt.ScanId == Guid.Empty || !IsDigest(receipt.IssueDigest) ||
            !string.Equals(receipt.IssueDigest, expectedIssueDigest, StringComparison.OrdinalIgnoreCase) ||
            receipt.Sequence <= 0 || receipt.Sequence != expectedSequence ||
            (receipt.Sequence == 1 ? receipt.PreviousReceiptDigest is not null : !IsDigest(receipt.PreviousReceiptDigest)) ||
            !string.Equals(receipt.PreviousReceiptDigest, expectedPreviousReceiptDigest, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The USB receipt does not match the current visit checkpoint.");

        ValidateFile(receipt.Result, $"{receipt.ScanId:N}.vax");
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

