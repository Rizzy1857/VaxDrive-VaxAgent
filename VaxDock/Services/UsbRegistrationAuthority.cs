using Microsoft.Win32;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using VaxDrive.Shared.Usb;

namespace VaxDrive.VaxDock.Services;

internal static class UsbRegistrationAuthority
{
    internal static byte[] Issue(Guid mediaId, string volume) =>
        WithPolicy((certificates, pin, days) => Sign(certificates, pin, days, mediaId, volume, DateTimeOffset.UtcNow));

    internal static DateTimeOffset CheckRegistration(Guid mediaId, IUsbIssueTarget target) =>
        WithPolicy((certificates, pin, _) => Verify(certificates, pin, mediaId, target, DateTimeOffset.UtcNow));

    internal static ECDsa OpenVerificationKey(DateTimeOffset now) =>
        WithPolicy((certificates, pin, _) => Resolve(certificates, pin, now).GetECDsaPublicKey()
            ?? throw new CryptographicException("USB registration verification key is unavailable."));

    private static T WithPolicy<T>(Func<IEnumerable<X509Certificate2>, string, int, T> operation)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\UsbRegistration");
        if (policy?.GetValue("CertificateSha256", null, RegistryValueOptions.DoNotExpandEnvironmentNames)
                is not string pin || pin.Length != 64 || !pin.All(char.IsAsciiHexDigit) ||
            policy.GetValue("ValidityDays") is not int days || days < 1)
            throw new CryptographicException("USB registration signing policy is missing or invalid.");

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        try
        {
            return operation(certificates, pin, days);
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    private static X509Certificate2 Resolve(IEnumerable<X509Certificate2> certificates, string pin, DateTimeOffset now)
    {
        var matches = certificates.Where(c => string.Equals(c.GetCertHashString(HashAlgorithmName.SHA256),
            pin, StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
        if (matches.Length != 1)
            throw new CryptographicException("USB registration requires exactly one pinned certificate.");
        var certificate = matches[0];
        var expiry = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
        if (now < certificate.NotBefore.ToUniversalTime() || now >= expiry ||
            !certificate.Extensions.OfType<X509KeyUsageExtension>().Any(usage =>
                usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)))
            throw new CryptographicException("The registration certificate is outside policy or cannot sign.");
        return certificate;
    }

    internal static DateTimeOffset Verify(IEnumerable<X509Certificate2> certificates, string pin,
        Guid mediaId, IUsbIssueTarget target, DateTimeOffset now)
    {
        var certificate = Resolve(certificates, pin, now);
        using var key = certificate.GetECDsaPublicKey()
            ?? throw new CryptographicException("The registration verification key is unavailable.");
        if (key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            throw new CryptographicException("USB registration requires a P-256 key.");
        target.ConfirmSelectionAndLayout();
        if (target.ReadVerificationFile("manifest.json", 16384) is not null ||
            target.ReadVerificationFile("manifest.sig", 64) is not null)
            throw new System.IO.InvalidDataException("Reconcile existing issue files before checkout.");
        var registration = SignedUsbRecords.VerifyRegistration(target.ReadRegistration(), key, mediaId,
            target.VolumePath, now, now);
        if (registration.ValidFrom < certificate.NotBefore.ToUniversalTime() ||
            registration.ExpiresAt > certificate.NotAfter.ToUniversalTime())
            throw new CryptographicException("Registration exceeds the signing certificate validity window.");
        target.ConfirmSelectionAndLayout();
        return registration.ExpiresAt;
    }

    internal static byte[] Sign(IEnumerable<X509Certificate2> certificates, string pin, int days,
        Guid mediaId, string volume, DateTimeOffset now)
    {
        if (days < 1)
            throw new CryptographicException("The registration lifetime must be positive.");
        var certificate = Resolve(certificates, pin, now);
        var expiry = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
        using var key = certificate.GetECDsaPrivateKey()
            ?? throw new CryptographicException("The registration signing key is unavailable.");
        if (key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            throw new CryptographicException("USB registration requires a P-256 key.");
        var end = days >= (expiry - now).TotalDays ? expiry : now.AddDays(days);
        var bytes = SignedUsbRecords.SignRegistration(new(1, mediaId, volume, now, end), key);
        using var publicKey = certificate.GetECDsaPublicKey()
            ?? throw new CryptographicException("The registration verification key is unavailable.");
        SignedUsbRecords.VerifyRegistration(bytes, publicKey, mediaId, volume, now, end);
        return bytes;
    }
}
