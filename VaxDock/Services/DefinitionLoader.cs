using System;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;

namespace VaxDrive.VaxDock.Services;

public sealed class DefinitionLoader
{
    private readonly TrustedDefinitionPackLoader _loader;

    public DefinitionLoader() : this(new TrustedDefinitionPackLoader()) { }

    internal DefinitionLoader(TrustedDefinitionPackLoader loader) => _loader = loader;

    public DefinitionPack LoadAndValidate(string filePath)
    {
        return _loader.Load(filePath);
    }
}
