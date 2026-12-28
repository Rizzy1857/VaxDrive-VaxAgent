using Microsoft.Win32;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Definitions;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Services;

namespace VaxDrive.VaxAgent;

internal sealed class FieldVisit(UsbIssue issue, byte[] manifest, byte[] signature, ECDsa signer,
    DockMedia media, VisitClock clock, VisitExpiryMonitor expiry, string checkpointDirectory) : IDisposable
{
    private FileStream? _reservation;
    internal string VolumePath => media.VolumePath;
    internal CancellationToken Token => expiry.Token;

    internal static FieldVisit? Open(string root)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\UsbCheckout");
        var verification = Path.Combine(root, "verification");
        if (policy is null && !Directory.Exists(verification) && !Directory.Exists(Path.Combine(root, "identity")))
            return null;
        if (policy is null || !Guid.TryParse(policy.GetValue("WorkstationId") as string, out var workstation))
            throw new InvalidDataException("This USB needs workstation enrollment.");
        var media = DockMedia.FindAll().SingleOrDefault();
        if (media is null || !string.Equals(media.Root, root, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Connect exactly one registered removable VAXDRIVE USB.");
        root = media.VolumePath;
        verification = Path.Combine(root, "verification");
        string checkpointDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "VaxDrive", "field-visit-checkpoints");
        var clock = new VisitClock(Path.Combine(checkpointDirectory, "clock.checkpoint"), TimeProvider.System);
        VisitExpiryMonitor? expiry = null;
        try
        {
            CheckLayout(root);

            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            using var issuer = Resolve(store, policy.GetValue("IssuerCertificateSha256") as string);
            using var worker = Resolve(store, policy.GetValue("WorkstationCertificateSha256") as string);
            using var publicKey = issuer.GetECDsaPublicKey() ?? throw new CryptographicException("Missing issuer key.");
            byte[] payload = Read(Path.Combine(verification, "manifest.json"), 16384);
            var candidate = JsonSerializer.Deserialize<UsbIssue>(payload) ?? throw new InvalidDataException("Missing visit.");
            byte[] signature = Read(Path.Combine(verification, "manifest.sig"), 64);
            var issue = SignedUsbRecords.VerifyIssue(payload, signature, publicKey, candidate.MediaId, 1, clock.Observe());
            using var workerKey = worker.GetECDsaPublicKey() ?? throw new CryptographicException("Missing workstation key.");
            if (issue.Version != 2 || issue.WorkstationId != workstation ||
                issue.WorkstationKeyDigest != SignedUsbRecords.KeyDigest(workerKey) || issue.AccessDigest is null)
                throw new InvalidDataException("Visit requires a valid assignment and access code.");
            byte[] registration = Read(Path.Combine(root, "identity", "registration.cert"), SignedUsbRecords.MaximumRegistrationBytes);
            if (issue.RegistrationDigest != Convert.ToHexString(SHA256.HashData(registration)))
                throw new InvalidDataException("The signed registration differs from the checkout.");
            using var definitions = new MemoryStream(Read(Path.Combine(root, "definitions", "definitions.enc"), 8388608), writable: false);
            if (!issue.Database.Matches(definitions))
                throw new InvalidDataException("The definition package differs from the signed visit.");
            if (Directory.EnumerateFileSystemEntries(Path.Combine(root, "results")).Any())
                throw new IOException("Return the existing results to Dock before starting a new visit.");

            ConfirmEmployee(issue);
            expiry = new VisitExpiryMonitor(clock, issue.ExpiresAt);
            VisitCodeAttempts.Prompt(issue, checkpointDirectory, expiry);
            var visit = new FieldVisit(issue, payload, signature, worker.GetECDsaPrivateKey()
                ?? throw new CryptographicException("Missing workstation signing key."), media, clock, expiry, checkpointDirectory);
            return visit;
        }
        catch
        {
            expiry?.Dispose();
            clock.Dispose();
            throw;
        }
    }

    private static void ConfirmEmployee(UsbIssue issue)
    {
        if (issue.EmployeeReference is not { } employee)
            throw new InvalidDataException("The signed visit has no employee assignment. Return to Dock for reissue.");
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsAuthenticated || identity.IsAnonymous || identity.IsGuest || identity.IsSystem || identity.User is null)
            throw new UnauthorizedAccessException("An authenticated Windows employee account is required.");
        string sid = identity.User.Value;
        if (SignedUsbRecords.EmployeeMatches(employee, sid, null)) return;
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var mappings = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\UsbCheckout\OperatorMappings");
        if (!SignedUsbRecords.EmployeeMatches(employee, sid, mappings?.GetValue(employee) as string))
            throw new UnauthorizedAccessException("This Windows account is not assigned to the signed visit.");
    }

    internal void ConfirmActive()
    {
        expiry.ConfirmActive();
        ConfirmEmployee(issue);
        if (!media.IsPresent() || !DockMedia.IsOnlyCandidate(media, DockMedia.FindAll()))
            throw new IOException("USB selection changed.");
    }

    internal void Screen()
    {
        ConfirmActive();
        string? blocked = new UsbMalwareGate().RunAsync(media, (_, _) => Task.CompletedTask, expiry.Token,
            () => { ConfirmActive(); return null; }).GetAwaiter().GetResult();
        if (blocked is not null) throw new IOException(blocked);
    }

    private void ConfirmFiles()
    {
        ConfirmActive();
        CheckLayout(VolumePath);
        if (!Read(Path.Combine(VolumePath, "verification", "manifest.json"), 16384).AsSpan().SequenceEqual(manifest) ||
            !Read(Path.Combine(VolumePath, "verification", "manifest.sig"), 64).AsSpan().SequenceEqual(signature) ||
            issue.RegistrationDigest != Convert.ToHexString(SHA256.HashData(Read(
                Path.Combine(VolumePath, "identity", "registration.cert"), SignedUsbRecords.MaximumRegistrationBytes))))
            throw new IOException("Signed field visit metadata changed.");
        using var definitions = new MemoryStream(Read(Path.Combine(VolumePath, "definitions", "definitions.enc"), 8388608), writable: false);
        if (!issue.Database.Matches(definitions))
            throw new InvalidDataException("The definition package differs from the signed visit.");
        if (Directory.EnumerateFileSystemEntries(Path.Combine(VolumePath, "results")).Any())
            throw new IOException("Return the existing results to Dock before scanning.");
    }

    private static FileStream ReserveLocally(string directory, UsbIssue issue)
    {
        string path = Path.Combine(directory, $"{issue.MediaId:N}.checkpoint");
        var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            if (file.Length != 0)
            {
                if (file.Length != sizeof(long)) throw new InvalidDataException("Invalid local visit checkpoint.");
                Span<byte> previous = stackalloc byte[sizeof(long)];
                file.ReadExactly(previous);
                if (BitConverter.ToInt64(previous) >= issue.Sequence)
                    throw new InvalidDataException("This visit sequence was already used on this account.");
            }
            file.Position = 0;
            file.Write(BitConverter.GetBytes(issue.Sequence));
            file.Flush(flushToDisk: true);
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private static X509Certificate2 Resolve(X509Store store, string? pin)
    {
        var now = DateTime.UtcNow;
        return store.Certificates.Cast<X509Certificate2>().Single(c =>
            string.Equals(pin, c.GetCertHashString(HashAlgorithmName.SHA256), StringComparison.OrdinalIgnoreCase)
            && c.NotBefore.ToUniversalTime() <= now && now < c.NotAfter.ToUniversalTime());
    }

    private static void CheckLayout(string root)
    {
        string[] required = ["identity", "definitions", "verification", "results"];
        string[] optional = ["System Volume Information", ".Spotlight-V100", ".fseventsd", "$RECYCLE.BIN"];
        CheckEntries(root, required, optional, directories: true);
        CheckEntries(Path.Combine(root, "identity"), ["registration.cert"], [], directories: false);
        CheckEntries(Path.Combine(root, "definitions"), ["definitions.enc", "inventory.json", "inventory.json.sig.json"], [], directories: false);
        CheckEntries(Path.Combine(root, "verification"), ["manifest.json", "manifest.sig"], [], directories: false);
        CheckEntries(Path.Combine(root, "results"), [], [], directories: false);
    }

    private static void CheckEntries(string directory, string[] required, string[] optional, bool directories)
    {
        CheckDirectory(directory);
        var remaining = new HashSet<string>(required, StringComparer.Ordinal);
        foreach (var entry in new DirectoryInfo(directory).EnumerateFileSystemInfos())
            if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                entry.Attributes.HasFlag(FileAttributes.Directory) != directories ||
                (!remaining.Remove(entry.Name) && !optional.Contains(entry.Name)))
                throw new InvalidDataException("Unexpected field USB content.");
        if (remaining.Count != 0)
            throw new InvalidDataException("Required field USB content is missing.");
    }

    private static void CheckDirectory(string directory)
    {
        if ((File.GetAttributes(directory) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != FileAttributes.Directory)
            throw new IOException("Invalid field visit directory.");
    }

    private static byte[] Read(string path, int limit)
    {
        if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new IOException("Invalid visit record file.");
        using var file = File.OpenRead(path);
        if (file.Length <= 0 || file.Length > limit)
            throw new InvalidDataException("Invalid visit record length.");
        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    internal DefinitionPack LoadDefinitions()
    {
        ConfirmFiles();
        return EncryptedDefinitionPack.Load(Path.Combine(VolumePath, "definitions"), issue, clock.ConfirmActive(issue.ExpiresAt));
    }

    internal void CheckStart(DefinitionPack? pack)
    {
        ConfirmFiles();
        if (pack is null || pack.PackVersion != issue.DatabaseVersion)
            throw new InvalidDataException("Visit expired or definition verification failed.");
        _reservation = ReserveLocally(checkpointDirectory, issue);
    }

    internal void Save(ScanResult result, Vax2RecipientKey recipient, byte[] build)
    {
        ConfirmFiles();
        PublishResult(issue, manifest, signer, result, VolumePath, recipient, build, expiry.BeginPublication,
            () => { if (!media.IsPresent()) throw new IOException("USB selection changed during publication."); });
    }

    internal static void PublishResult(UsbIssue issue, byte[] manifest, ECDsa signer, ScanResult result, string volumeRoot,
        Vax2RecipientKey recipient, byte[] build, Action authorize, Action confirmMedia)
    {
        string directory = Path.Combine(volumeRoot, "results");
        CheckDirectory(directory);
        if (Directory.EnumerateFileSystemEntries(directory).Any() ||
            !Read(Path.Combine(volumeRoot, "verification", "manifest.json"), 16384).AsSpan().SequenceEqual(manifest))
            throw new IOException("The visit changed during collection.");
        var id = Guid.Parse(result.ScanId);
        var json = JsonSerializer.SerializeToUtf8Bytes(result);
        try
        {
            var encrypted = Vax2Envelope.Encrypt(json, recipient.RecipientId, recipient.Key, result.EvidenceSchemaVersion, build);
            var receipt = SignedUsbRecords.SignReceipt(issue, manifest, issue.WorkstationId!.Value, id, 1, null, encrypted, signer);
            void Publish(string suffix, byte[] bytes)
            {
                confirmMedia();
                string target = Path.Combine(directory, id.ToString("N") + suffix);
                string temp = target + ".tmp";
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    stream.Write(bytes);
                    stream.Flush(true);
                }
                File.Move(temp, target);
                using var readBack = File.OpenRead(target);
                if (readBack.Length != bytes.Length || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(readBack), SHA256.HashData(bytes)))
                    throw new IOException("Published field result read-back differs.");
            }
            authorize();
            Publish(".vax", encrypted);
            Publish(".receipt.sig", receipt.Signature);
            Publish(".receipt.json", receipt.Payload);
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public void Dispose()
    {
        expiry.Dispose();
        clock.Dispose();
        _reservation?.Dispose();
        signer.Dispose();
    }
}
