using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using VaxDrive.Shared.Usb;

namespace VaxDrive.Shared.Definitions;

internal sealed record UsbDefinitionInventory(int Version, string PublisherKeyId, string PackVersion,
    long Sequence, DateTimeOffset Generated, DateTimeOffset ExpiresAt, UsbFile Database)
{
    internal static UsbDefinitionInventory Verify(TrustedDefinitionPackLoader loader, byte[] payload,
        byte[] signature, Stream database, DateTimeOffset now, long minimumSequence = 1)
    {
        if (payload.Length is 0 or > TrustedDefinitionPackLoader.MaximumSignatureBytes ||
            signature.Length is 0 or > TrustedDefinitionPackLoader.MaximumSignatureBytes)
            throw new InvalidDataException("Invalid definition inventory or signature size.");
        var (publisher, floor) = loader.VerifyPublisher(payload, signature);
        var inventory = JsonSerializer.Deserialize<UsbDefinitionInventory>(payload, new JsonSerializerOptions
        {
            AllowDuplicateProperties = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
        });
        if (inventory is not { Version: 1 } || inventory.PublisherKeyId != publisher ||
            inventory.Sequence < Math.Max(1, Math.Max(floor, minimumSequence)) ||
            string.IsNullOrWhiteSpace(inventory.PackVersion) || inventory.PackVersion.Length > 128 ||
            inventory.Generated == default || inventory.Generated > now || inventory.ExpiresAt <= now)
            throw new InvalidDataException("Invalid, outdated or expired definition inventory.");
        if (inventory.Database is not { Name: "definitions.enc", Length: > 0 and <= 8388608, Sha256.Length: 64 } file ||
            !file.Sha256.All(char.IsAsciiHexDigit) || !file.Matches(database))
            throw new InvalidDataException("Encrypted definitions do not match the publisher inventory.");
        return inventory;
    }
}
