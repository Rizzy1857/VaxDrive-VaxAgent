using Microsoft.Win32;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;

namespace VaxDrive.VaxDock.Services;

internal static class DefinitionPackPublisher
{
    internal static DefinitionPack Publish(string cache, List<SoftwareCveRule> rules, int days)
    {
        return WithSigner(days, (keyId, floor, signer, now) =>
        {
            var loader = DockDefinitions.Loader();
            cache = DockDefinitions.Cache(cache);
            Directory.CreateDirectory(cache);
            using var publishingLock = new FileStream(Path.Combine(cache, ".definition-publish.lock"),
                FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            long sequence = Math.Max(Math.Max(floor, now.ToUnixTimeSeconds()),
                checked(DefinitionPackInstaller.HighestAcceptedSequence(cache) + 1));
            foreach (var path in Directory.EnumerateFiles(cache, "definitions_*.json"))
            {
                if (path.EndsWith(".sig.json", StringComparison.OrdinalIgnoreCase))
                    continue;
                try
                {
                    sequence = Math.Max(sequence, checked(loader.Load(path).Sequence + 1));
                }
                catch (DefinitionPackValidationException)
                {
                    // An unusable pack does not participate in the local sequence calculation.
                }
            }

            var pack = new DefinitionPack
            {
                SchemaVersion = rules.Any(rule => rule.Match.VersionScheme is not null) ? 2 : 1,
                PackVersion = "reviewed-" + sequence.ToString(CultureInfo.InvariantCulture),
                Sequence = sequence,
                PublisherKeyId = keyId,
                PublishedBy = App.Session.Name,
                Generated = now.ToString("O"),
                ExpiresAt = now.AddDays(days).ToString("O"),
                SoftwareCveRules = rules
            };
            return SignAndInstall(pack, signer, cache, loader);
        });
    }

    internal static T WithSigner<T>(int days, Func<string, long, ECDsa, DateTimeOffset, T> action)
    {
        var current = DockSession.Open();
        if (current.Name != App.Session.Name || current.RoleSummary != App.Session.RoleSummary)
            throw new UnauthorizedAccessException("Dock permissions changed. Reopen Dock.");
#if DEBUG
        if (current.DevelopmentPublisher && App.Session.DevelopmentPublisher)
        {
            using var developmentKey = DockDefinitions.OpenSigner();
            return action(DockDefinitions.PublisherId, 1, developmentKey, DateTimeOffset.UtcNow);
        }
#endif
        if (!App.Session.Managed || !App.Session.Allows(DockPermission.Publish))
            throw new UnauthorizedAccessException("A managed Publisher session is required.");

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\DefinitionSigning");
        if (policy?.GetValue("PublisherKeyId") is not string keyId || string.IsNullOrWhiteSpace(keyId) ||
            policy.GetValue("CertificateSha256") is not string pin || pin.Length != 64 || !pin.All(char.IsAsciiHexDigit))
            throw new DefinitionPackValidationException("IT must configure the definition signing policy.");

        var (publishers, floor) = DefinitionTrustStore.ReadMachinePolicy();
        if (!publishers.ContainsKey(keyId))
            throw new DefinitionPackValidationException("The signing publisher is not enrolled in definition trust policy.");

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        var now = DateTimeOffset.UtcNow;
        try
        {
            var matches = certificates.Cast<X509Certificate2>().Where(c =>
                string.Equals(c.GetCertHashString(HashAlgorithmName.SHA256), pin, StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
            if (matches.Length != 1 || now.UtcDateTime < matches[0].NotBefore.ToUniversalTime() ||
                now.AddDays(days).UtcDateTime > matches[0].NotAfter.ToUniversalTime())
                throw new DefinitionPackValidationException("The pinned signing certificate must be valid for the pack's lifetime.");

            using var signer = matches[0].GetECDsaPrivateKey();
            if (signer is null || signer.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
                throw new DefinitionPackValidationException("The signing certificate needs an accessible P-256 private key.");

            return action(keyId, floor, signer, now);
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    internal static DefinitionPack SignAndInstall(DefinitionPack pack, ECDsa signer, string cache,
        TrustedDefinitionPackLoader loader)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(pack);
        return DefinitionPackInstaller.Install(payload, Sign(payload, pack.PublisherKeyId, signer), cache, loader);
    }

    internal static byte[] Sign(byte[] payload, string keyId, ECDsa signer) =>
        JsonSerializer.SerializeToUtf8Bytes(new DefinitionSignatureEnvelope
        {
            SignatureVersion = 1,
            KeyId = keyId,
            Algorithm = "ECDSA_P256_SHA256_P1363",
            Signature = Convert.ToBase64String(signer.SignData(payload, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        });
}