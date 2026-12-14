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
        if (!File.Exists(definitionsPath))
            return null;

        try
        {
            return new TrustedDefinitionPackLoader().Load(definitionsPath);
        }
        catch (Exception ex) when (ex is DefinitionPackValidationException or IOException
            or UnauthorizedAccessException or CryptographicException)
        {
            Console.WriteLine($"[!] Definition verification failed: {ex.Message}");
            return null;
        }
    }
}
