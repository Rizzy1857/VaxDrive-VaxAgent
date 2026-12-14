using System;
using System.IO;
using System.Security.Cryptography;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;

namespace VaxDrive.VaxAgent.Definitions;

public sealed class DefinitionLoader
{
    public DefinitionPack? Load(string definitionsPath)
    {
        try
        {
            string? directory = Path.GetDirectoryName(definitionsPath);
            if (!string.IsNullOrEmpty(directory) && Path.GetFileName(definitionsPath) == "definitions.json" &&
                (File.Exists(Path.Combine(directory, "definitions.enc")) ||
                 File.Exists(Path.Combine(directory, "inventory.json")) ||
                 File.Exists(Path.Combine(directory, "inventory.json.sig.json"))))
                return EncryptedDefinitionPack.Load(directory);
            if (!File.Exists(definitionsPath))
                return null;
            return new TrustedDefinitionPackLoader().Load(definitionsPath);
        }
        catch (Exception ex) when (ex is DefinitionPackValidationException or IOException
            or UnauthorizedAccessException or CryptographicException or InvalidDataException
            or System.Text.Json.JsonException or System.Security.SecurityException)
        {
            Console.WriteLine($"[!] Definition verification failed: {ex.Message}");
            return null;
        }
    }
}
