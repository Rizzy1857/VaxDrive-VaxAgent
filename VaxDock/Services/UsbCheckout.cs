using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using VaxDrive.Shared.Usb;
using VaxDrive.VaxDock.Data;

namespace VaxDrive.VaxDock.Services;

internal static class UsbCheckout
{
    internal sealed record Policy(Guid WorkstationId, string IssuerPin, string WorkstationPin, int DurationMinutes);

    internal static int ParseDuration(object? value) => value switch
    {
        null => 30,
        int minutes when minutes > 0 => minutes,
        _ => throw new InvalidDataException("DurationMinutes must be a positive DWORD within the signed integer range.")
    };

    internal static UsbIssue Issue(UsbVisitStore visits, WindowsUsbIssueTarget target, Guid mediaId,
        Policy confirmedPolicy, DockSession session, CancellationToken token, out string accessCode)
    {
        session.ConfirmMediaAccess();
        token.ThrowIfCancellationRequested();
        var policy = ReadPolicy();
        if (policy != confirmedPolicy)
            throw new InvalidDataException("The checkout policy changed. Start checkout again.");

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        try
        {
            var now = DateTimeOffset.UtcNow;
            var issuerCertificate = Resolve(certificates, policy.IssuerPin, now);
            var workstationCertificate = Resolve(certificates, policy.WorkstationPin, now);
            using var issuer = issuerCertificate.GetECDsaPrivateKey()
                ?? throw new CryptographicException("The USB issuer private key is unavailable.");
            using var workstation = workstationCertificate.GetECDsaPublicKey()
                ?? throw new CryptographicException("The enrolled workstation public key is unavailable.");
            using var authority = UsbRegistrationAuthority.OpenVerificationKey(now);
            if (new[] { issuer, workstation, authority }.Any(key =>
                    key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value) ||
                new[] { issuer, workstation, authority }.Select(SignedUsbRecords.KeyDigest).Distinct().Count() != 3)
                throw new CryptographicException("Checkout requires three separate P-256 keys.");

            var registrationExpiry = UsbRegistrationAuthority.CheckRegistration(mediaId, target);
            var inventory = target.VerifyDefinitions(now);
            var expires = new[] { now.AddMinutes(policy.DurationMinutes), registrationExpiry, inventory.ExpiresAt,
                new DateTimeOffset(issuerCertificate.NotAfter.ToUniversalTime()),
                new DateTimeOffset(workstationCertificate.NotAfter.ToUniversalTime()) }.Min();
            if (expires <= DateTimeOffset.UtcNow)
                throw new InvalidDataException("Checkout credentials or definitions have expired.");

            var issue = new UsbIssue(2, mediaId, Guid.NewGuid(), visits.NextIssueSequence(mediaId), now, expires,
                inventory.PackVersion, inventory.Database, policy.WorkstationId, SignedUsbRecords.KeyDigest(workstation));
            accessCode = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            issue = issue with
            {
                AccessDigest = SignedUsbRecords.AccessDigest(issue.VisitId, accessCode),
                EmployeeReference = session.EmployeeReference,
                RegistrationDigest = Convert.ToHexString(SHA256.HashData(target.ReadRegistration()))
            };
            var record = SignedUsbRecords.SignIssue(issue, issuer, now);
            visits.AcceptVerifiedDefinitions(inventory);
            session.ConfirmMediaAccess();
            token.ThrowIfCancellationRequested();
            visits.Reserve(mediaId.ToString("N"), policy.WorkstationId, record.Payload, record.Signature, issuer, workstation, now);
            try
            {
                UsbIssuePublication.Publish(visits, target, mediaId, policy.WorkstationId, record, issuer, workstation,
                    authority, TimeProvider.System, token);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or CryptographicException or
                                       OperationCanceledException or Microsoft.Data.Sqlite.SqliteException or System.Security.SecurityException)
            {
                throw new IOException("A checkout reservation exists, but publication did not complete. Keep the USB at Dock for reconciliation. " + ex.Message, ex);
            }
            return issue;
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    internal static Policy ReadPolicy()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\UsbCheckout");
        if (!Guid.TryParseExact(key?.GetValue("WorkstationId") as string, "D", out var workstation) ||
            workstation == Guid.Empty || key?.GetValue("IssuerCertificateSha256") is not string issuer ||
            key.GetValue("WorkstationCertificateSha256") is not string worker ||
            !IsPin(issuer) || !IsPin(worker))
            throw new CryptographicException("USB checkout policy requires a workstation ID and pinned issuer and workstation certificates.");
        return new Policy(workstation, issuer, worker, ParseDuration(key.GetValue("DurationMinutes")));
    }

    private static bool IsPin(string value) => value.Length == 64 && value.All(char.IsAsciiHexDigit);

    private static X509Certificate2 Resolve(X509Certificate2Collection certificates, string pin, DateTimeOffset now)
    {
        var matches = certificates.Cast<X509Certificate2>().Where(cert =>
            string.Equals(cert.GetCertHashString(HashAlgorithmName.SHA256), pin, StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
        if (matches.Length != 1 || now.UtcDateTime < matches[0].NotBefore.ToUniversalTime() ||
            now.UtcDateTime >= matches[0].NotAfter.ToUniversalTime())
            throw new CryptographicException("A pinned checkout certificate is missing, ambiguous or expired.");
        var usage = matches[0].Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (usage is not null && !usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature))
            throw new CryptographicException("A pinned checkout certificate does not permit digital signatures.");
        return matches[0];
    }
}
