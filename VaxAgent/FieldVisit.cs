using Microsoft.Win32;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Usb;

namespace VaxDrive.VaxAgent;

internal sealed class FieldVisit(UsbIssue issue, byte[] manifest, ECDsa signer) : IDisposable
{
    internal static FieldVisit? Open(string root)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\UsbCheckout");
        var verification = Path.Combine(root, "verification");
        if (policy is null && !Directory.Exists(verification) && !Directory.Exists(Path.Combine(root, "identity")))
            return null;
        if (policy is null || !Guid.TryParse(policy.GetValue("WorkstationId") as string, out var workstation))
            throw new InvalidDataException("This USB needs workstation enrollment.");
        foreach (string folder in new[] { "verification", "definitions", "identity", "results" })
            CheckDirectory(Path.Combine(root, folder));

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        using var issuer = Resolve(store, policy.GetValue("IssuerCertificateSha256") as string);
        using var worker = Resolve(store, policy.GetValue("WorkstationCertificateSha256") as string);
        using var publicKey = issuer.GetECDsaPublicKey() ?? throw new CryptographicException("Missing issuer key.");
        byte[] payload = Read(Path.Combine(verification, "manifest.json"), 16384);
        var candidate = JsonSerializer.Deserialize<UsbIssue>(payload) ?? throw new InvalidDataException("Missing visit.");
        var issue = SignedUsbRecords.VerifyIssue(payload, Read(Path.Combine(verification, "manifest.sig"), 64),
            publicKey, candidate.MediaId, 1, DateTimeOffset.UtcNow);
        using var workerKey = worker.GetECDsaPublicKey() ?? throw new CryptographicException("Missing workstation key.");
        if (issue.Version != 2 || issue.WorkstationId != workstation ||
            issue.WorkstationKeyDigest != SignedUsbRecords.KeyDigest(workerKey) || issue.AccessDigest is null)
            throw new InvalidDataException("Visit requires a valid assignment and access code.");
        byte[] registration = Read(Path.Combine(root, "identity", "registration.cert"), SignedUsbRecords.MaximumRegistrationBytes);
        if (issue.RegistrationDigest != Convert.ToHexString(SHA256.HashData(registration)))
            throw new InvalidDataException("The signed registration differs from the checkout.");
        using var definitions = File.OpenRead(Path.Combine(root, "definitions", "definitions.enc"));
        if (!issue.Database.Matches(definitions))
            throw new InvalidDataException("The definition package differs from the signed visit.");
        if (Directory.EnumerateFileSystemEntries(Path.Combine(root, "results")).Any())
            throw new IOException("Return the existing results to Dock before starting a new visit.");

        Console.WriteLine($"Visit expires {issue.ExpiresAt:u}.");
        if (Console.IsInputRedirected)
            throw new InvalidOperationException("Enter the visit code at the local console.");
        for (int attempt = 0; attempt < 3; attempt++)
        {
            Console.Write("Visit code: ");
            var input = new System.Text.StringBuilder(32);
            while (true)
            {
                var key = Console.ReadKey(true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Escape) throw new OperationCanceledException("Canceled.");
                if (key.Key == ConsoleKey.Backspace && input.Length > 0) input.Length--;
                if (char.IsAsciiHexDigit(key.KeyChar) && input.Length < 32) input.Append(key.KeyChar);
            }
            Console.WriteLine();
            if (DateTimeOffset.UtcNow >= issue.ExpiresAt) break;
            if (SignedUsbRecords.AcceptsCode(issue, input.ToString()))
                return new FieldVisit(issue, payload, worker.GetECDsaPrivateKey()
                    ?? throw new CryptographicException("Missing workstation signing key."));
        }
        throw new UnauthorizedAccessException("Visit code rejected or expired.");
    }

    private static X509Certificate2 Resolve(X509Store store, string? pin)
    {
        var now = DateTime.UtcNow;
        return store.Certificates.Cast<X509Certificate2>().Single(c =>
            string.Equals(pin, c.GetCertHashString(HashAlgorithmName.SHA256), StringComparison.OrdinalIgnoreCase)
            && c.NotBefore.ToUniversalTime() <= now && now < c.NotAfter.ToUniversalTime());
    }

    private static void CheckDirectory(string directory)
    {
        if ((File.GetAttributes(directory) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != FileAttributes.Directory)
            throw new IOException("Invalid field visit directory.");
    }

    private static byte[] Read(string path, int limit)
    {
        using var file = File.OpenRead(path);
        if (file.Length <= 0 || file.Length > limit)
            throw new InvalidDataException("Invalid visit record length.");
        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    internal void CheckStart(DefinitionPack? pack)
    {
        if (pack is null || pack.PackVersion != issue.DatabaseVersion || DateTimeOffset.UtcNow >= issue.ExpiresAt)
            throw new InvalidDataException("Visit expired or definition verification failed.");
    }

    internal void Save(ScanResult result, string directory, Vax2RecipientKey recipient, byte[] build)
    {
        CheckDirectory(directory);
        if (Directory.EnumerateFileSystemEntries(directory).Any() ||
            !Read(Path.Combine(directory, "..", "verification", "manifest.json"), 16384).AsSpan().SequenceEqual(manifest))
            throw new IOException("The visit changed during collection.");
        var id = Guid.Parse(result.ScanId);
        var json = JsonSerializer.SerializeToUtf8Bytes(result);
        try
        {
            var encrypted = Vax2Envelope.Encrypt(json, recipient.RecipientId, recipient.Key, result.EvidenceSchemaVersion, build);
            var receipt = SignedUsbRecords.SignReceipt(issue, manifest, issue.WorkstationId!.Value, id, 1, null, encrypted, signer);
            void Publish(string suffix, byte[] bytes)
            {
                string target = Path.Combine(directory, id.ToString("N") + suffix);
                string temp = target + ".tmp";
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    stream.Write(bytes);
                    stream.Flush(true);
                }
                File.Move(temp, target);
            }
            Publish(".vax", encrypted);
            Publish(".receipt.sig", receipt.Signature);
            Publish(".receipt.json", receipt.Payload);
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public void Dispose() => signer.Dispose();
}
