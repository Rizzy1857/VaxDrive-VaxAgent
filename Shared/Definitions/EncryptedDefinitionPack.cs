using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Buffers.Binary;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;
using VaxDrive.Models;
using VaxDrive.Shared.Evidence;
using VaxDrive.Shared.Usb;

namespace VaxDrive.Shared.Definitions;

internal static class EncryptedDefinitionPack
{
    private static readonly byte[] Profile = SHA256.HashData("VaxDrive.Definitions.v1"u8);

    internal static byte[] Encrypt(byte[] payload, byte[] signature, Vax2RecipientKey recipient)
    {
        if (payload.Length == 0 || payload.LongLength > TrustedDefinitionPackLoader.MaximumPackBytes ||
            signature.Length is 0 or > TrustedDefinitionPackLoader.MaximumSignatureBytes)
            throw new InvalidDataException("Invalid signed definition pack size.");

        byte[] plaintext = new byte[4 + signature.Length + payload.Length];
        try
        {
            BinaryPrimitives.WriteInt32BigEndian(plaintext, signature.Length);
            signature.CopyTo(plaintext, 4);
            payload.CopyTo(plaintext, 4 + signature.Length);
            return Vax2Envelope.Encrypt(plaintext, recipient.RecipientId, recipient.Key, 1, Profile);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    internal static DefinitionPack Load(string directory, UsbIssue? visit = null, DateTimeOffset? observedAt = null)
    {
        var loader = new TrustedDefinitionPackLoader();
        byte[] Read(string name, long limit) =>
            TrustedDefinitionPackLoader.ReadBounded(Path.Combine(directory, name), limit);
        byte[] encrypted = Read("definitions.enc", 8388608);
        using var stream = new MemoryStream(encrypted, writable: false);
        var now = observedAt ?? DateTimeOffset.UtcNow;
        var inventory = UsbDefinitionInventory.Verify(loader,
            Read("inventory.json", TrustedDefinitionPackLoader.MaximumSignatureBytes),
            Read("inventory.json.sig.json", TrustedDefinitionPackLoader.MaximumSignatureBytes), stream, now);
        if (visit is not null && (inventory.Database != visit.Database || inventory.PackVersion != visit.DatabaseVersion || inventory.ExpiresAt < visit.ExpiresAt))
            throw new InvalidDataException("The loaded encrypted definition package differs from the signed visit.");

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(@"SOFTWARE\Policies\VaxDrive\Definitions");
        if (!Guid.TryParseExact(policy?.GetValue("RecipientId") as string, "D", out var id) ||
            id == Guid.Empty || policy?.GetValue("RecipientCertificateSha256") is not string pin ||
            pin.Length != 64 || !pin.All(char.IsAsciiHexDigit))
            throw new CryptographicException("Definition decryption policy is unavailable.");

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        try
        {
            using var recipient = WindowsVax2Recipients.Resolve(certificates, id, pin, true, now, requireCurrent: true);
            return Decrypt(loader, inventory, encrypted, recipient, now);
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    internal static DefinitionPack Decrypt(TrustedDefinitionPackLoader loader, UsbDefinitionInventory inventory,
        byte[] encrypted, Vax2RecipientKey recipient, DateTimeOffset now)
    {
        var contents = Vax2Envelope.Decrypt(encrypted, recipient.RecipientId, recipient.Key);
        try
        {
            if (contents.SchemaVersion != 1 || !contents.CollectorBuildDigest.AsSpan().SequenceEqual(Profile))
                throw new InvalidDataException("Unexpected encrypted definition profile.");
            if (contents.Plaintext.Length < 5)
                throw new InvalidDataException("Truncated definition bundle.");
            int length = BinaryPrimitives.ReadInt32BigEndian(contents.Plaintext);
            if (length is <= 0 or > TrustedDefinitionPackLoader.MaximumSignatureBytes ||
                length >= contents.Plaintext.Length - 4)
                throw new InvalidDataException("Invalid definition signature length.");
            byte[] payload = contents.Plaintext[(4 + length)..];
            try
            {
                var pack = loader.Verify(payload, contents.Plaintext[4..(4 + length)], inventory.Sequence, now);
                if (pack.Sequence != inventory.Sequence || pack.PackVersion != inventory.PackVersion ||
                    pack.PublisherKeyId != inventory.PublisherKeyId ||
                    DateTimeOffset.Parse(pack.ExpiresAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal) < inventory.ExpiresAt)
                    throw new InvalidDataException("Decrypted rules disagree with the signed inventory.");
                return pack;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contents.Plaintext);
        }
    }
}
