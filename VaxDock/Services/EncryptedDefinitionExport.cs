using Microsoft.Win32;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using VaxDrive.Shared.Definitions;
using VaxDrive.Shared.Evidence;

namespace VaxDrive.VaxDock.Services;

internal static class EncryptedDefinitionExport
{
    internal static string Export(string source, string cache)
    {
        cache = DockDefinitions.Cache(cache);
        var loader = DockDefinitions.Loader();
        byte[] payload = TrustedDefinitionPackLoader.ReadBounded(source, TrustedDefinitionPackLoader.MaximumPackBytes);
        byte[] signature = TrustedDefinitionPackLoader.ReadBounded(source + ".sig.json", TrustedDefinitionPackLoader.MaximumSignatureBytes);
        var pack = loader.Verify(payload, signature, DefinitionPackInstaller.HighestAcceptedSequence(cache));

        return DefinitionPackPublisher.WithSigner(0, (keyId, _, signer, now) =>
        {
            if (pack.PublisherKeyId != keyId)
                throw new DefinitionPackValidationException("Export requires the same publisher that signed the selected pack.");

            string Save(Vax2RecipientKey recipient)
            {
                var bundle = Create(payload, signature, recipient, signer, loader, now);
                string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VaxDock", App.Session.DevelopmentPublisher ? "DevelopmentExports" : "DefinitionExports");
                string folder = Path.Combine(root, $"definitions-{pack.Sequence}-{Guid.NewGuid():N}");
                string pending = folder + ".pending";
                Directory.CreateDirectory(pending);
                File.WriteAllBytes(Path.Combine(pending, "definitions.enc"), bundle.Encrypted);
                File.WriteAllBytes(Path.Combine(pending, "inventory.json"), bundle.Inventory);
                File.WriteAllBytes(Path.Combine(pending, "inventory.json.sig.json"), bundle.Signature);
                Directory.Move(pending, folder);
                return folder;
            }
#if DEBUG
            if (App.Session.DevelopmentPublisher)
            {
                using var localRecipient = DockDefinitions.OpenRecipient();
                return Save(localRecipient);
            }
#endif
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var policy = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\Definitions");
            if (!Guid.TryParseExact(policy?.GetValue("RecipientId") as string, "D", out var id) || id == Guid.Empty ||
                policy?.GetValue("RecipientCertificateSha256") is not string pin || pin.Length != 64 || !pin.All(char.IsAsciiHexDigit))
                throw new DefinitionPackValidationException("IT must configure the definition recipient certificate.");

            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var certificates = store.Certificates;
            try
            {
                using var recipient = WindowsVax2Recipients.Resolve(certificates, id, pin, false, now, requireCurrent: true);
                return Save(recipient);
            }
            finally
            {
                foreach (var certificate in certificates)
                    certificate.Dispose();
            }
        });
    }

    internal static (byte[] Encrypted, byte[] Inventory, byte[] Signature) Create(byte[] payload, byte[] signature,
        Vax2RecipientKey recipient, ECDsa signer, TrustedDefinitionPackLoader loader, DateTimeOffset now)
    {
        var pack = loader.Verify(payload, signature, now: now);
        byte[] encrypted = EncryptedDefinitionPack.Encrypt(payload, signature, recipient);
        var inventory = new UsbDefinitionInventory(1, pack.PublisherKeyId, pack.PackVersion, pack.Sequence, now,
            DateTimeOffset.Parse(pack.ExpiresAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal),
            new("definitions.enc", encrypted.Length, Convert.ToHexString(SHA256.HashData(encrypted))));
        byte[] inventoryBytes = JsonSerializer.SerializeToUtf8Bytes(inventory);
        byte[] inventorySignature = DefinitionPackPublisher.Sign(inventoryBytes, pack.PublisherKeyId, signer);
        using var stream = new MemoryStream(encrypted, writable: false);
        UsbDefinitionInventory.Verify(loader, inventoryBytes, inventorySignature, stream, now);
        return (encrypted, inventoryBytes, inventorySignature);
    }
}
