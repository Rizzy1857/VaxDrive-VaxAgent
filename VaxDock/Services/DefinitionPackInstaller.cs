using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using VaxDrive.Models;
using VaxDrive.Shared.Definitions;

namespace VaxDrive.VaxDock.Services;

internal static class DefinitionPackInstaller
{
    internal static DefinitionPack Install(string source, string cache, TrustedDefinitionPackLoader loader)
    {
        byte[] payload = TrustedDefinitionPackLoader.ReadBounded(source, TrustedDefinitionPackLoader.MaximumPackBytes);
        byte[] signature = TrustedDefinitionPackLoader.ReadBounded(source + ".sig.json",
            TrustedDefinitionPackLoader.MaximumSignatureBytes);
        return Install(payload, signature, cache, loader);
    }

    internal static DefinitionPack Install(byte[] payload, byte[] signature, string cache, TrustedDefinitionPackLoader loader)
    {
        var pack = loader.Verify(payload, signature);

        Directory.CreateDirectory(cache);
        using var installLock = new FileStream(Path.Combine(cache, ".definition-install.lock"),
            FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        string checkpointPath = Path.Combine(cache, ".definition-checkpoint.json");
        var accepted = ReadCheckpoint(cache);
        string digest = Convert.ToHexString(SHA256.HashData(payload));
        if (accepted is not null && pack.Sequence < accepted.Sequence)
            throw new DefinitionPackValidationException("A newer definition sequence was already accepted on this Dock.");
        if (accepted is not null && pack.Sequence == accepted.Sequence && digest != accepted.Digest)
            throw new DefinitionPackValidationException("This definition sequence was already accepted with different content.");

        string final = Path.Combine(cache, $"definitions_{pack.Sequence}_{digest}.json");
        string pending = final + ".pending";
        string pendingCheckpoint = checkpointPath + ".pending";
        if (File.Exists(final))
        {
            var stored = TrustedDefinitionPackLoader.ReadBounded(final, TrustedDefinitionPackLoader.MaximumPackBytes);
            if (!stored.AsSpan().SequenceEqual(payload))
                throw new DefinitionPackValidationException("The installed definitions file has changed.");
            loader.Load(final);
            if (accepted?.Sequence == pack.Sequence)
                return pack;
        }

        try
        {
            // Reserve the sequence before making the pack visible. The same bytes can retry after interruption.
            File.WriteAllBytes(pendingCheckpoint, JsonSerializer.SerializeToUtf8Bytes(new Checkpoint(pack.Sequence, digest)));
            File.Move(pendingCheckpoint, checkpointPath, overwrite: true);
            if (!File.Exists(final))
            {
                File.WriteAllBytes(pending, payload);
                File.WriteAllBytes(final + ".sig.json", signature);
                File.Move(pending, final);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(pendingCheckpoint);
            TryDelete(pending);
            if (!File.Exists(final))
                TryDelete(final + ".sig.json");
            throw;
        }
        return pack;
    }

    internal static DefinitionPack? LoadAccepted(string cache, TrustedDefinitionPackLoader loader)
    {
        var checkpoint = ReadCheckpoint(cache);
        if (checkpoint is null) return null;
        string path = Path.Combine(cache, $"definitions_{checkpoint.Sequence}_{checkpoint.Digest}.json");
        byte[] payload = TrustedDefinitionPackLoader.ReadBounded(path, TrustedDefinitionPackLoader.MaximumPackBytes);
        if (Convert.ToHexString(SHA256.HashData(payload)) != checkpoint.Digest)
            throw new DefinitionPackValidationException("The accepted definitions changed on disk.");
        byte[] signature = TrustedDefinitionPackLoader.ReadBounded(path + ".sig.json", TrustedDefinitionPackLoader.MaximumSignatureBytes);
        DefinitionPack pack = loader.Verify(payload, signature);
        if (pack.Sequence != checkpoint.Sequence)
            throw new DefinitionPackValidationException("The accepted definition sequence is inconsistent.");
        return pack;
    }

    internal static long HighestAcceptedSequence(string cache) => ReadCheckpoint(cache)?.Sequence ?? 0;

    private static Checkpoint? ReadCheckpoint(string cache)
    {
        string path = Path.Combine(cache, ".definition-checkpoint.json");
        if (!File.Exists(path))
            return null;

        try
        {
            var checkpoint = JsonSerializer.Deserialize<Checkpoint>(TrustedDefinitionPackLoader.ReadBounded(path, 1024));
            if (checkpoint is { Sequence: > 0, Digest.Length: 64 } && checkpoint.Digest.All(char.IsAsciiHexDigit))
                return checkpoint;
        }
        catch (JsonException ex)
        {
            throw new DefinitionPackValidationException("The local definition checkpoint cannot be read.", ex);
        }

        throw new DefinitionPackValidationException("The local definition checkpoint is invalid.");
    }

    private sealed record Checkpoint(long Sequence, string Digest);

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Preserve the original install error. Incomplete files cannot load as packs.
        }
    }
}
