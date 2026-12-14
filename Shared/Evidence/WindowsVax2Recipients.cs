using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace VaxDrive.Shared.Evidence;

internal sealed record Vax2RecipientKey(Guid RecipientId, RSA Key) : IDisposable
{
    public void Dispose() => Key.Dispose();
}

internal static class WindowsVax2Recipients
{
    private const string PolicyPath = @"SOFTWARE\Policies\VaxDrive\Evidence";

    internal static Vax2RecipientKey OpenEncryptionKey()
    {
        using var policy = OpenPolicy();
        if (!Guid.TryParseExact(policy.GetValue("CurrentRecipientId") as string, "D", out var id) || id == Guid.Empty)
            throw new CryptographicException("The current VAX2 recipient is missing or invalid.");

        return OpenPinnedKey(policy, id, requirePrivateKey: false);
    }

    internal static Vax2RecipientKey OpenDecryptionKey(Guid recipientId)
    {
        using var policy = OpenPolicy();
        return OpenPinnedKey(policy, recipientId, requirePrivateKey: true);
    }

    private static RegistryKey OpenPolicy()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("VAX2 recipient enrollment requires Windows.");

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        return machine.OpenSubKey(PolicyPath)
            ?? throw new CryptographicException("VAX2 recipient policy is unavailable.");
    }

    private static Vax2RecipientKey OpenPinnedKey(RegistryKey policy, Guid recipientId, bool requirePrivateKey)
    {
        using var recipients = policy.OpenSubKey("Recipients");
        string? pin = recipients?.GetValue(recipientId.ToString("D")) as string;
        if (recipientId == Guid.Empty || pin?.Length != 64 || !pin.All(char.IsAsciiHexDigit))
            throw new CryptographicException("The VAX2 recipient has no valid certificate pin.");

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        X509Certificate2Collection certificates = store.Certificates;
        try
        {
            return Resolve(certificates, recipientId, pin, requirePrivateKey, DateTimeOffset.UtcNow);
        }
        finally
        {
            foreach (X509Certificate2 certificate in certificates)
                certificate.Dispose();
        }
    }

    internal static Vax2RecipientKey Resolve(IEnumerable<X509Certificate2> certificates, Guid recipientId,
        string pin, bool requirePrivateKey, DateTimeOffset now, bool requireCurrent = false)
    {
        X509Certificate2? match = null;
        foreach (var certificate in certificates)
        {
            if (!string.Equals(certificate.GetCertHashString(HashAlgorithmName.SHA256), pin,
                    StringComparison.OrdinalIgnoreCase))
                continue;

            if (match is not null)
                throw new CryptographicException("The VAX2 recipient certificate is ambiguous.");
            match = certificate;
        }

        if (match is null)
            throw new CryptographicException("The pinned VAX2 recipient certificate is unavailable.");

        // Archived evidence may require a retained certificate beyond its issuance window.
        if ((!requirePrivateKey || requireCurrent) && (now < match.NotBefore.ToUniversalTime() || now >= match.NotAfter.ToUniversalTime()))
            throw new CryptographicException("The current VAX2 recipient certificate is outside its validity window.");

        var usage = match.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (usage is not null && (usage.KeyUsages & X509KeyUsageFlags.KeyEncipherment) == 0)
            throw new CryptographicException("The pinned certificate does not permit key encipherment.");

        RSA? key = requirePrivateKey ? match.GetRSAPrivateKey() : match.GetRSAPublicKey();
        if (key is null)
            throw new CryptographicException("The required VAX2 RSA key is unavailable.");
        if (key.KeySize < 3072)
        {
            key.Dispose();
            throw new CryptographicException("The VAX2 recipient RSA key is smaller than 3072 bits.");
        }

        return new Vax2RecipientKey(recipientId, key);
    }
}
